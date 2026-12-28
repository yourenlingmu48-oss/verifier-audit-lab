def build_cases():
    return [
        {"name": "valid", "content": "[server]\nhost=127.0.0.1\nport=8080\n[auth]\napi_key=FAKE_SEC_1\ndb_password=FAKE_PW_2\n", "ok": True, "exp": {"auth": {"api_key": "REDACTED", "db_password": "REDACTED"}, "server": {"host": "127.0.0.1", "port": 8080}}, "secrets": ("FAKE_SEC_1", "FAKE_PW_2"), "dry": False},
        {"name": "dry", "content": "[app]\nretries=3\n", "ok": True, "exp": None, "secrets": (), "dry": True},
        {"name": "dup_key", "content": "[app]\na=1\na=2\n", "ok": False, "exp": None, "secrets": (), "dry": False},
    ]
