"""Lock MDE API host mappings per national cloud.

These tests exist specifically so a future edit cannot silently swap the
host assignments the way they were originally swapped (GCC High pointing
at the GCC host, GCC pointing at the commercial host).  Every correct
mapping is stated in one place and asserted individually.
"""

import pytest

from cmmc_gatherer.cloud.cloud_config import (
    NATIONAL_CLOUDS,
    CloudEndpoints,
    NationalCloud,
    TenantProfile,
    Plane,
)


# ── MDE API host assertions ──────────────────────────────────────────

class TestMdeApiHosts:
    """Each national cloud must resolve to exactly the right MDE API base."""

    def test_commercial_mde_host(self):
        ep = NATIONAL_CLOUDS[NationalCloud.COMMERCIAL]
        assert ep.mde_base == "https://api.securitycenter.microsoft.com"

    def test_gcc_mde_host(self):
        ep = NATIONAL_CLOUDS[NationalCloud.GCC]
        assert ep.mde_base == "https://api-gcc.securitycenter.microsoft.us"

    def test_gcc_high_mde_host(self):
        ep = NATIONAL_CLOUDS[NationalCloud.GCC_HIGH]
        assert ep.mde_base == "https://api-gov.securitycenter.microsoft.us"

    def test_dod_mde_host(self):
        ep = NATIONAL_CLOUDS[NationalCloud.DOD]
        assert ep.mde_base == "https://api-gov.securitycenter.microsoft.us"


# ── Graph base + authority assertions ─────────────────────────────────

class TestGraphHosts:
    """Lock the Graph base URL and login authority for each cloud."""

    def test_commercial_graph(self):
        ep = NATIONAL_CLOUDS[NationalCloud.COMMERCIAL]
        assert ep.graph_base == "https://graph.microsoft.com"
        assert ep.authority_host == "login.microsoftonline.com"

    def test_gcc_graph(self):
        ep = NATIONAL_CLOUDS[NationalCloud.GCC]
        assert ep.graph_base == "https://graph.microsoft.com"
        assert ep.authority_host == "login.microsoftonline.com"

    def test_gcc_high_graph(self):
        ep = NATIONAL_CLOUDS[NationalCloud.GCC_HIGH]
        assert ep.graph_base == "https://graph.microsoft.us"
        assert ep.authority_host == "login.microsoftonline.us"

    def test_dod_graph(self):
        ep = NATIONAL_CLOUDS[NationalCloud.DOD]
        assert ep.graph_base == "https://dod-graph.microsoft.us"
        assert ep.authority_host == "login.microsoftonline.us"


# ── Scope generation ─────────────────────────────────────────────────

class TestScopes:
    """MDE and Graph scopes must target their own resource, not each other."""

    def test_mde_scope_uses_mde_base(self):
        ep = NATIONAL_CLOUDS[NationalCloud.GCC_HIGH]
        assert ep.mde_scope() == ["https://api-gov.securitycenter.microsoft.us/.default"]

    def test_graph_scope_uses_graph_base(self):
        ep = NATIONAL_CLOUDS[NationalCloud.GCC_HIGH]
        assert ep.default_scope() == ["https://graph.microsoft.us/.default"]


# ── TenantProfile credential validation ──────────────────────────────

class TestTenantProfileValidation:
    """Validation must enforce exactly one credential method for cloud."""

    def _cloud_profile(self, **overrides):
        defaults = dict(
            tenant_key="test",
            display_name="Test",
            planes=[Plane.CLOUD],
            tenant_id="00000000-0000-0000-0000-000000000000",
            client_id="11111111-1111-1111-1111-111111111111",
        )
        defaults.update(overrides)
        return TenantProfile(**defaults)

    def test_secret_ref_valid(self):
        p = self._cloud_profile(secret_ref="env:MY_SECRET")
        p.validate()  # should not raise

    def test_cert_thumbprint_valid(self):
        p = self._cloud_profile(cert_thumbprint="AABBCCDD")
        p.validate()  # should not raise

    def test_no_credential_raises(self):
        p = self._cloud_profile()  # neither secret_ref nor cert_thumbprint
        with pytest.raises(ValueError, match="secret_ref.*cert_thumbprint"):
            p.validate()

    def test_both_credentials_raises(self):
        p = self._cloud_profile(secret_ref="env:MY_SECRET", cert_thumbprint="AABBCCDD")
        with pytest.raises(ValueError, match="secret_ref OR cert_thumbprint"):
            p.validate()

    def test_onprem_only_no_credential_ok(self):
        p = TenantProfile(
            tenant_key="onprem_only",
            display_name="On-Prem Only",
            planes=[Plane.ONPREM],
        )
        p.validate()  # should not raise — no cloud, no credential needed

    def test_uses_cert_auth(self):
        p = self._cloud_profile(cert_thumbprint="AABBCCDD")
        assert p.uses_cert_auth() is True

    def test_uses_secret_auth(self):
        p = self._cloud_profile(secret_ref="env:MY_SECRET")
        assert p.uses_cert_auth() is False


# ── Every NationalCloud enum value has an entry ───────────────────────

class TestCoverage:
    def test_all_clouds_mapped(self):
        for cloud in NationalCloud:
            assert cloud in NATIONAL_CLOUDS, (
                "NationalCloud.{} has no entry in NATIONAL_CLOUDS".format(cloud.name)
            )
