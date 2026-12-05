import pytest

from netlog_collector.config import ConfigError, from_env


def base(**extra):
    return {**extra}


def test_defaults_enable_nothing():
    cfg = from_env({})
    assert cfg.adguard == () and cfg.unifi_url == ""
    assert cfg.poll_interval == 60 and cfg.vlogs_url == "http://victorialogs:9428"
    assert cfg.unifi_logs == ("all", "threat-alert") and cfg.unifi_verify_tls is False


def test_adguard_instances_and_credentials():
    cfg = from_env({"ADGUARD_INSTANCES": "primary=http://a:80, backup=http://b:8080/",
                    "ADGUARD_PRIMARY_USER": "u1", "ADGUARD_PRIMARY_PASS": "p1",
                    "ADGUARD_BACKUP_USER": "u2", "ADGUARD_BACKUP_PASS": "p2"})
    assert [(i.name, i.url, i.user) for i in cfg.adguard] == [("primary", "http://a:80", "u1"),
                                                              ("backup", "http://b:8080", "u2")]


def test_dashes_in_instance_names_map_to_underscores():
    cfg = from_env({"ADGUARD_INSTANCES": "back-up=http://b", "ADGUARD_BACK_UP_USER": "u",
                    "ADGUARD_BACK_UP_PASS": "p"})
    assert cfg.adguard[0].user == "u"


@pytest.mark.parametrize("env,fragment", [
    ({"ADGUARD_INSTANCES": "noequals"}, "name=url"),
    ({"ADGUARD_INSTANCES": "bad name=http://a"}, "letters, digits"),
    ({"ADGUARD_INSTANCES": "a=ftp://x"}, "http"),
    ({"ADGUARD_INSTANCES": "a=http://x,a=http://y", "ADGUARD_A_USER": "u", "ADGUARD_A_PASS": "p"}, "twice"),
    ({"ADGUARD_INSTANCES": "a=http://x"}, "ADGUARD_A_USER"),
    ({"UNIFI_URL": "https://g"}, "UNIFI_USER"),
    ({"UNIFI_URL": "gateway"}, "http"),
    ({"POLL_INTERVAL": "abc"}, "whole number"),
    ({"POLL_INTERVAL": "1"}, "at least"),
    ({"ADGUARD_EXCLUDE_CLIENTS": "not-an-ip"}, "not an IP"),
    ({"UNIFI_REDACT": "KEYONLY"}, "KEY:PARAM"),
])
def test_invalid_configuration_is_rejected(env, fragment):
    with pytest.raises(ConfigError) as exc:
        from_env(env)
    assert fragment in str(exc.value)


def test_unifi_and_redaction_settings():
    cfg = from_env({"UNIFI_URL": "https://g/", "UNIFI_USER": "u", "UNIFI_PASS": "p",
                    "UNIFI_VERIFY_TLS": "true", "UNIFI_LOGS": "all",
                    "UNIFI_REDACT": "K1:TRIGGER, K1:Client, K2:X",
                    "ADGUARD_REDACT_DOMAINS_FOR": "10.0.0.0/24, 10.1.1.1"})
    assert cfg.unifi_url == "https://g" and cfg.unifi_verify_tls is True and cfg.unifi_logs == ("all",)
    assert cfg.redact_map() == {"K1": {"trigger", "client"}, "K2": {"x"}}
    assert len(cfg.adguard_redact_for) == 2


def test_password_is_not_in_repr():
    cfg = from_env({"UNIFI_URL": "https://g", "UNIFI_USER": "u", "UNIFI_PASS": "topsecret"})
    assert "topsecret" not in repr(cfg)


def test_flows_are_off_by_default_and_opt_in():
    base = {"UNIFI_URL": "https://g", "UNIFI_USER": "u", "UNIFI_PASS": "p"}
    cfg = from_env(base)
    assert cfg.unifi_flows is False and cfg.unifi_flows_backfill_hours == 1
    cfg = from_env({**base, "UNIFI_FLOWS": "true", "UNIFI_FLOWS_BACKFILL_HOURS": "3"})
    assert cfg.unifi_flows is True and cfg.unifi_flows_backfill_hours == 3


def test_flows_need_the_unifi_connection():
    with pytest.raises(ConfigError, match="UNIFI_URL"):
        from_env({"UNIFI_FLOWS": "true"})


def test_cloudflare_is_off_by_default():
    cfg = from_env({})
    assert cfg.cloudflare is False and cfg.cloudflare_zone == "" and cfg.cloudflare_backfill_hours == 24


def test_cloudflare_needs_a_token_when_on():
    with pytest.raises(ConfigError, match="CLOUDFLARE_API_TOKEN"):
        from_env({"CLOUDFLARE_ANALYTICS": "true", "CLOUDFLARE_ZONE": "example.test"})


def test_cloudflare_needs_a_zone_when_on():
    with pytest.raises(ConfigError, match="CLOUDFLARE_ZONE"):
        from_env({"CLOUDFLARE_ANALYTICS": "true", "CLOUDFLARE_API_TOKEN": "t"})


def test_cloudflare_settings_are_read():
    cfg = from_env({"CLOUDFLARE_ANALYTICS": "yes", "CLOUDFLARE_API_TOKEN": " tok ", "CLOUDFLARE_ZONE": "Example.Test",
                    "CLOUDFLARE_BACKFILL_HOURS": "6"})
    assert cfg.cloudflare and cfg.cloudflare_token == "tok" and cfg.cloudflare_zone == "example.test"
    assert cfg.cloudflare_backfill_hours == 6


def test_cloudflare_zone_must_be_a_domain():
    with pytest.raises(ConfigError, match="CLOUDFLARE_ZONE"):
        from_env({"CLOUDFLARE_ANALYTICS": "true", "CLOUDFLARE_API_TOKEN": "t", "CLOUDFLARE_ZONE": "not a domain"})


def test_the_token_never_appears_in_repr():
    cfg = from_env({"CLOUDFLARE_ANALYTICS": "true", "CLOUDFLARE_API_TOKEN": "tok-secret", "CLOUDFLARE_ZONE": "example.test"})
    assert "tok-secret" not in repr(cfg)
