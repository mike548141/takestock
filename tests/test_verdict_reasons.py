"""The sentences behind a verdict below acceptable: causes, evidence and the change."""

from __future__ import annotations

import pytest

from takestock import roles, verdict_reasons
from takestock.model import CryptoAsset
from takestock.policy import Policy
from takestock.readers import falcon_zta

STATIC = ["TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_GCM_SHA384",
          "TLS_RSA_WITH_AES_128_CBC_SHA"]
SHA1 = ["TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]
GOOD = ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]


def tls(policy: Policy, suites: list[str], **kw) -> CryptoAsset:
    base = {"name": "TLS app.example.test:443", "data_state": "in-transit", "protocol": "tls",
            "host": "app.example.test", "port": "443", "protocol_versions": ["TLSv1.2"],
            "key_exchange": ["ecdh_p256"], "signatures": ["rsa_2048"],
            "symmetric": sorted(set(suites))}
    base.update(kw)
    return policy.apply(CryptoAsset(**base))


def flagged(*flags: str, **kw) -> CryptoAsset:
    base = {"name": "a row", "data_state": "identity", "verdict": "weak", "flags": list(flags)}
    base.update(kw)
    return CryptoAsset(**base)


# ── when there is something to say ──────────────────────────────────────────


@pytest.mark.parametrize("verdict", ["acceptable", "strong", "pqc", "unknown", "n/a"])
def test_a_verdict_that_is_not_below_acceptable_has_no_reason(policy, verdict):
    row = flagged("drive-unencrypted", verdict=verdict)
    assert verdict_reasons.reasons(row, policy) == []
    assert verdict_reasons.reason_text(row, policy) == ""
    assert verdict_reasons.change_text(row, policy) == ""


# ── cipher suites ───────────────────────────────────────────────────────────


def test_cipher_suites_are_grouped_by_what_is_wrong_with_them(policy):
    row = tls(policy, STATIC + SHA1 + GOOD, key_exchange=["ecdh_p256", "rsa"])
    assert row.verdict == "weak"
    static, sha1 = verdict_reasons.reasons(row, policy)
    assert static.cause == "Static RSA key exchange"
    assert static.evidence == ("3 of the 6 cipher suites it accepts, the ones starting TLS_RSA_")
    assert "recorded past sessions can be decrypted" in static.why
    assert sha1.cause == "SHA-1 message authentication"
    assert sha1.evidence == ("2 of the 6 cipher suites it accepts, the ones ending _SHA (1 of them "
                             "also counted under static RSA key exchange)")


def test_the_change_says_what_the_rest_would_grade(policy):
    both = tls(policy, STATIC + SHA1 + GOOD, key_exchange=["ecdh_p256", "rsa"])
    text = verdict_reasons.change_text(both, policy).splitlines()
    assert text[0].startswith("Turn off the cipher suites starting TLS_RSA_")
    assert text[1].startswith("Turn off the cipher suites ending _SHA")
    assert text[2] == ("Each of these keeps the verdict weak by itself. With all of them done, the "
                       "rest of what was read grades acceptable.")
    one = tls(policy, [SHA1[1], *GOOD])
    assert verdict_reasons.change_text(one, policy).splitlines()[-1] == (
        "With that done, the rest of what was read grades acceptable.")


def test_the_grade_it_promises_is_the_grade_the_changed_row_gets(policy):
    row = tls(policy, STATIC + SHA1 + GOOD, key_exchange=["ecdh_p256", "rsa"])
    changed = tls(policy, GOOD)
    assert verdict_reasons.grade_without(row, policy) == changed.verdict == "acceptable"
    # Either cause alone still holds the verdict down.
    assert tls(policy, [SHA1[1], *GOOD]).verdict == "weak"
    assert tls(policy, STATIC[:2] + GOOD).verdict == "weak"
    # Grading the rest leaves the row itself alone.
    assert row.verdict == "weak" and len(row.symmetric) == 6


def test_no_grade_is_promised_when_nothing_graded_is_left(policy):
    row = policy.apply(CryptoAsset(name="mail key", data_state="email-auth", protocol="dkim",
                                   signatures=["rsa_1024"]))
    assert verdict_reasons.grade_without(row, policy) == "unknown"
    assert verdict_reasons.change_text(row, policy) == (
        "Issue a new key of at least 2048 bits and retire this one.")


def test_an_old_version_is_worded_once(policy):
    row = tls(policy, GOOD, protocol_versions=["TLSv1.0", "TLSv1.1", "TLSv1.2"])
    (reason,) = verdict_reasons.reasons(row, policy)
    assert reason.evidence == "TLS 1.0 and TLS 1.1"
    read_elsewhere = flagged("deprecated-protocol:TLSv1.1", protocol="tls")
    (reason,) = verdict_reasons.reasons(read_elsewhere, policy)
    assert (reason.cause, reason.evidence) == ("An outdated TLS version is accepted", "TLS 1.1")


# ── other protocols ─────────────────────────────────────────────────────────


def test_a_gateway_that_falls_back_says_so(policy):
    row = policy.apply(CryptoAsset(
        name="IKE vpn.example.test:500", data_state="in-transit", protocol="ike",
        symmetric=["aes-cbc-256"], hashes=["sha1", "sha256"],
        extra={"ike_dh_groups": ["14", "2"], "ike_prf": ["hmac-sha1", "hmac-sha2-256"],
               "ike_preferred": {"hash": "sha256", "group": "14"},
               "ike_weakest": {"hash": "sha1", "group": "2"}}))
    group, sha1 = verdict_reasons.reasons(row, policy)
    asked = ", accepted when the other end asks, though a stronger choice is preferred"
    assert group.evidence == f"Diffie-Hellman group 2 (1024-bit){asked}"
    assert sha1.evidence == f"SHA-1 for deriving keys and SHA-1 for checking messages{asked}"
    assert verdict_reasons.grade_without(row, policy) == "acceptable"


def test_ssh_settings_keep_the_names_an_administrator_would_look_for(policy):
    row = policy.apply(CryptoAsset(
        name="SSH build.example.test:22", data_state="in-transit", protocol="ssh",
        symmetric=["3des-cbc", "aes256-ctr"],
        extra={"ssh_kex": ["diffie-hellman-group14-sha1", "curve25519-sha256"],
               "ssh_mac": ["hmac-sha1", "hmac-sha2-256"], "ssh_hostkey": ["ssh-ed25519"]}))
    cipher, sha1 = verdict_reasons.reasons(row, policy)
    assert cipher.evidence == "3des-cbc"
    assert sha1.evidence == "diffie-hellman-group14-sha1 and hmac-sha1"


def test_every_weak_token_of_the_bundled_baseline_has_its_own_words(policy):
    asked = 0
    for table, tokens in policy.b.items():
        if not isinstance(tokens, dict):
            continue
        for token, grade in tokens.items():
            if grade == "weak":
                asked += 1
                assert verdict_reasons._kind(table, str(token)) != "other", (table, token)
    assert asked > 40


# ── findings ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("key", list(verdict_reasons.FINDINGS))
def test_every_finding_is_worded_in_full_without_its_code(policy, key):
    value = {"plaintext:": "telnet", "cleartext-egress:": "telnet", "cleartext-http:": "8081",
             "deprecated-protocol:": "TLSv1.0", "capability-ceiling:": "TLSv1.1",
             "signin-legacy-flow:": "devicecode:4", "mail-legacy-tls:": "TLSv1.0",
             "credential-lifetime-excessive:": "10y", "control-off:": "session-lock",
             "exploited-defect-overdue:": "2030-01-02"}.get(key, "4")
    flag = key + value if key.endswith(":") else key
    (reason,) = verdict_reasons.reasons(flagged(flag), policy)
    assert reason.cause != verdict_reasons.UNWORDED
    assert reason.cause and reason.why.endswith(".") and reason.change.endswith(".")
    for text in (reason.text(), reason.change):
        assert key.rstrip(":") not in text or key in ("plaintext:",)
        assert "  " not in text and ".." not in text and " 0 " not in text


def test_a_finding_with_no_words_is_named_not_dropped(policy):
    (reason,) = verdict_reasons.reasons(flagged("new-finding", "weak-floor"), policy)
    assert reason.cause == verdict_reasons.UNWORDED and reason.evidence == "new-finding"


def test_an_unencrypted_service_says_how_it_was_judged(policy):
    from takestock.plaintext import CONVENTION_BASIS
    row = flagged("plaintext:telnet", "cleartext-exposure:credentials", data_state="in-transit",
                  port="23", notes=f"No encryption. {CONVENTION_BASIS}")
    (reason,) = verdict_reasons.reasons(row, policy)
    assert reason.evidence == ("remote sign-in (Telnet) on port 23, judged from the port number and "
                               "not tested")
    assert "passwords" in reason.why and "SSH" in reason.change
    row.notes, row.extra = "", {"plaintext_outcome": "cleartext-served"}
    assert verdict_reasons.reasons(row, policy)[0].evidence.endswith("confirmed by a test")


def test_a_listener_whose_feature_was_not_measured_claims_no_more(policy):
    row = flagged("plaintext:intel-amt-http", "cleartext-exposure:unmeasured", port="16992")
    (reason,) = verdict_reasons.reasons(row, policy)
    assert "was not measured" in reason.why
    assert reason.change.startswith("First check whether the feature is switched on.")


def test_platform_controls_are_grouped_by_what_they_protect(policy):
    row = flagged("no-secure-boot", "legacy-bios-firmware", falcon_zta.LEGACY_BIOS_FLAG,
                  "no-credential-guard", data_state="estate")
    boot, memory = verdict_reasons.reasons(row, policy)
    assert boot.evidence == "Secure Boot and UEFI firmware"
    assert "older BIOS mode" in boot.change
    assert memory.evidence == "Credential Guard"
    assert verdict_reasons.change_text(row, policy).count("only newer hardware brings it") == 1


def test_the_change_for_a_platform_control_is_one_that_can_be_made(policy):
    """A control the maker or the processor supplies is never something to turn on."""
    def change(*flags: str) -> str:
        return " ".join(r.change for r in verdict_reasons.reasons(flagged(*flags), policy))

    assert change("no-secure-boot") == "Turn on Secure Boot."
    assert change("no-hardware-security-testing").startswith("Update the machine's firmware")
    assert "Turn on" not in change("no-mode-based-execution-control")


def test_every_platform_control_the_reader_grades_is_named(policy):
    for flag in falcon_zta.CONTROLS.values():
        (reason,) = verdict_reasons.reasons(flagged(flag), policy)
        assert reason.cause != verdict_reasons.UNWORDED and flag not in reason.text()


# ── who can make the change ─────────────────────────────────────────────────


def test_a_provider_operated_service_names_who_can_change_it(policy):
    role = roles.vendor_endpoint({"host": "login.example.com", "vendor": "Example Cloud Inc.",
                                  "service": "Sign-in service", "carries": "sign-ins"})
    assert roles.operator_of(role) == "Example Cloud Inc."
    row = tls(policy, STATIC + GOOD, role=role)
    assert verdict_reasons.change_text(row, policy).endswith(
        "Example Cloud Inc. operates this service, so only they can make this change.")


def test_no_operator_is_named_for_the_organisations_own_service():
    assert roles.operator_of(roles.public_endpoint("www.example.test")) == ""
    assert roles.operator_of(roles.vendor_endpoint({"host": "x.example.com"})) == ""
