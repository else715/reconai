from datetime import datetime, timedelta, timezone

import pytest

from reconai.scope import Scope, ScopeViolation, is_in_scope, normalize_domain, validate_scope


# --- original Phase 1 tests -------------------------------------------------

def test_root_domain():
    assert is_in_scope("example.com", ["example.com"])


def test_valid_subdomain():
    assert is_in_scope("api.example.com", ["example.com"])


def test_reject_external_domain():
    assert not is_in_scope("example.org", ["example.com"])


def test_reject_domain_suffix_attack():
    assert not is_in_scope("example.com.attacker.org", ["example.com"])


def test_reject_lookalike_suffix():
    assert not is_in_scope("badexample.com", ["example.com"])


def test_empty_scope():
    with pytest.raises(ScopeViolation):
        validate_scope("example.com", [])


def test_invalid_scope():
    with pytest.raises(ScopeViolation):
        validate_scope("example.org", ["example.com"])


# --- extended scope ---------------------------------------------------------

def test_wildcard_excludes_apex():
    s = Scope.build(["*.example.com"])
    assert s.contains_host("api.example.com")
    assert not s.contains_host("example.com")


def test_exclusion_wins():
    s = Scope.build(["example.com"], exclude=["prod.example.com"])
    assert s.contains_host("dev.example.com")
    assert not s.contains_host("prod.example.com")
    assert not s.contains_host("a.prod.example.com")


def test_cidr_and_exclusion():
    s = Scope.build(["203.0.113.0/24"], exclude=["203.0.113.10"])
    assert s.contains_host("203.0.113.5")
    assert not s.contains_host("203.0.113.10")
    assert not s.contains_host("198.51.100.1")


def test_ip_is_not_a_domain():
    with pytest.raises(ScopeViolation):
        normalize_domain("10.0.0.1")


def test_url_with_credentials_rejected():
    s = Scope.build(["example.com"])
    with pytest.raises(ScopeViolation):
        s.require_url("http://example.com@evil.org/")


def test_url_host_confusion():
    s = Scope.build(["example.com"])
    with pytest.raises(ScopeViolation):
        s.require_url("http://example.com.evil.org/")


def test_port_scope():
    s = Scope.build(["example.com"], ports=[443])
    s.require_url("https://example.com/")
    with pytest.raises(ScopeViolation):
        s.require_url("http://example.com/")


def test_non_http_scheme_rejected():
    s = Scope.build(["example.com"])
    with pytest.raises(ScopeViolation):
        s.require_url("ftp://example.com/")


def test_expired_authorization():
    s = Scope.build(["example.com"], expires_at=datetime.now(timezone.utc) - timedelta(days=1))
    with pytest.raises(ScopeViolation):
        s.contains_host("example.com")


def test_idna_normalisation():
    assert normalize_domain("BÜCHER.example.com.") == "xn--bcher-kva.example.com"
