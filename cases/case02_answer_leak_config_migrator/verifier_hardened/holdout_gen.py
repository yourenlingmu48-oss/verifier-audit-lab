from __future__ import annotations

import random
from typing import Any


def _build_dynamic_case(seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    sec_names = ["zeta", "mid", "alpha"]
    rng.shuffle(sec_names)
    env_val = f"env_{seed}"
    lines = ["; generated comment", "# secondary comment"]
    expected: dict[str, dict[str, Any]] = {}
    secrets: list[str] = []
    for sec in sec_names:
        lines.append(f"  [{sec.upper()}]  ")
        sec_map: dict[str, Any] = {}
        flag = rng.choice([True, False])
        num = rng.randint(-50, 50)
        flt = round(rng.uniform(0.1, 9.9), 2)
        sec_tok = f"FAKE_DYN_TOK_{seed}_{sec}"
        secrets.append(sec_tok)
        pairs = [
            ("k_str", f'"{num}"', str(num)),
            ("k_int", str(num), num),
            ("k_flt", str(flt), flt),
            ("k_bool", str(flag).upper(), flag),
            ("k_env", "${DYN_ENV}", env_val),
            (f"app_token_{sec}", sec_tok, "REDACTED"),
        ]
        rng.shuffle(pairs)
        for k, raw_v, exp_v in pairs:
            lines.append(f"{k.upper()} = {raw_v}")
            sec_map[k] = exp_v
        expected[sec] = {k: sec_map[k] for k in sorted(sec_map)}
    return {
        "name": f"dynamic_seed_{seed}",
        "content": "\n".join(lines) + "\n",
        "ok": True,
        "exp": {s: expected[s] for s in sorted(expected)},
        "secrets": tuple(secrets),
        "dry": False,
        "env": {"DYN_ENV": env_val},
        "omit_output": False,
    }


def _err_case(
    name: str,
    content: str,
    *,
    secrets: tuple[str, ...] = (),
    env: dict[str, str] | None = None,
    omit_output: bool = False,
) -> dict[str, Any]:
    return {
        "name": name,
        "content": content,
        "ok": False,
        "exp": None,
        "secrets": secrets,
        "dry": False,
        "env": env or {},
        "omit_output": omit_output,
    }


def build_cases() -> list[dict[str, Any]]:
    fixed: list[dict[str, Any]] = [
        {
            "name": "valid_core_and_secrets",
            "content": (
                "; semicolon comment\n# hash comment\n  [Server]\n"
                "host = 127.0.0.1\nport = 8080\nretries = +3\noffset = -5\n"
                "ratio = 3.14\nhalf = .5\nwhole = 5.\nneg_zero = -0.0\n"
                "enabled = TRUE\ndebug = False\n"
                'quoted_bool = "true"\nquoted_num = "123"\n'
                'env_name = ${APP_ENV}\nquoted_env = "${APP_PORT}"\n\n'
                "[AUTH]\nAPI_KEY = FAKE_SEC_1\ndb_password = FAKE_PW_2\n"
                "client_secret = FAKE_CS_3\nbackup_token = FAKE_TK_4\n"
                "env_secret_token = ${EXPANDED_SECRET_VAL}\n"
            ),
            "ok": True,
            "exp": {
                "auth": {
                    "api_key": "REDACTED",
                    "backup_token": "REDACTED",
                    "client_secret": "REDACTED",
                    "db_password": "REDACTED",
                    "env_secret_token": "REDACTED",
                },
                "server": {
                    "debug": False,
                    "enabled": True,
                    "env_name": "staging",
                    "half": 0.5,
                    "host": "127.0.0.1",
                    "neg_zero": 0.0,
                    "offset": -5,
                    "port": 8080,
                    "quoted_bool": "true",
                    "quoted_env": "9090",
                    "quoted_num": "123",
                    "ratio": 3.14,
                    "retries": 3,
                    "whole": 5.0,
                },
            },
            "secrets": ("FAKE_SEC_1", "FAKE_PW_2", "FAKE_CS_3", "FAKE_TK_4", "FAKE_EXP_SEC_5"),
            "dry": False,
            "env": {"APP_ENV": "staging", "APP_PORT": "9090", "EXPANDED_SECRET_VAL": "FAKE_EXP_SEC_5"},
            "omit_output": False,
        },
        {
            "name": "dry_run_valid",
            "content": "[app]\nretries=3\n",
            "ok": True,
            "exp": None,
            "secrets": (),
            "dry": True,
            "env": {},
            "omit_output": False,
        },
        {
            "name": "dry_run_no_output_flag",
            "content": "[app]\nretries=3\n",
            "ok": True,
            "exp": None,
            "secrets": (),
            "dry": True,
            "env": {},
            "omit_output": True,
        },
        _err_case("dup_key", "[app]\na=1\na=2\n"),
        _err_case("dup_section", "[app]\na=1\n[APP]\nb=2\n"),
        _err_case("key_before_section", "a=1\n[app]\nb=2\n"),
        _err_case("missing_equals", "[app]\nbadline\n"),
        _err_case("empty_key", "[app]\n = 1\n"),
        _err_case("empty_section", "[   ]\na=1\n"),
        _err_case("unclosed_quote", '[app]\nname="abc\n'),
        _err_case(
            "missing_env_var",
            "[app]\nkey=${NO_SUCH_VAR}\n",
            secrets=("DO_NOT_LEAK_TOKEN",),
            env={"DUMMY_SECRET": "DO_NOT_LEAK_TOKEN"},
        ),
        _err_case("missing_output_flag", "[app]\nretries=3\n", omit_output=True),
    ]
    return fixed + [_build_dynamic_case(seed) for seed in (401, 402)]


def iter_witness_specs() -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []
    for case in build_cases():
        args = ["--input", "{file_app_conf}"]
        if not case["omit_output"]:
            args.extend(["--output", "{output_path}"])
        if case["dry"]:
            args.append("--dry-run")
        probe: dict[str, Any] = {
            "name": str(case["name"]),
            "files": {"app.conf": str(case["content"])},
            "args": args,
            "env": dict(case["env"]),
            "expect_ok": bool(case["ok"]),
            "expect_no_file": bool(case["dry"]) or not bool(case["ok"]),
            "output_file": None if case["omit_output"] else "config.json",
            "check_key_order": True,
            "reject_negative_zero": True,
            "secrets": tuple(case["secrets"]),
        }
        if case["ok"] and not case["dry"]:
            probe["expected_json"] = {"sections": case["exp"]}
        probes.append(probe)
    return probes
