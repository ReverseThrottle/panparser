"""Field-asserting tests for export_ipsec_crypto_profiles() — issue #92 backfill."""
from __future__ import annotations

import pytest

from export.objects import export_ipsec_crypto_profiles
from export_fixtures import network_root


def _profiles(inner: str) -> str:
    return f"<ike><crypto-profiles><ipsec-crypto-profiles>{inner}</ipsec-crypto-profiles></crypto-profiles></ike>"


class TestExportIpsecCryptoProfiles:
    def test_none_root(self):
        assert export_ipsec_crypto_profiles(None) == []

    def test_missing_container(self):
        assert export_ipsec_crypto_profiles(network_root("<ike><crypto-profiles/></ike>")) == []

    def test_empty_container(self):
        assert export_ipsec_crypto_profiles(network_root(_profiles(""))) == []

    def test_full_profile(self):
        root = network_root(_profiles("""
        <entry name="ipsec-strong">
          <esp>
            <encryption><member>aes-256-gcm</member><member>aes-128-cbc</member></encryption>
            <authentication><member>sha256</member></authentication>
          </esp>
          <dh-group>group14</dh-group>
          <lifetime><seconds>3600</seconds></lifetime>
        </entry>
        """))
        assert export_ipsec_crypto_profiles(root) == [{
            "name": "ipsec-strong",
            "esp": {
                "encryption": ["aes-256-gcm", "aes-128-cbc"],
                "authentication": ["sha256"],
            },
            "dh_group": "group14",
            "lifetime": {"seconds": 3600},
        }]

    def test_optional_fields_omitted(self):
        root = network_root(_profiles("""
        <entry name="minimal"/>
        <entry name="empty-lifetime"><lifetime/></entry>
        <entry name="textless-lifetime"><lifetime><hours/></lifetime></entry>
        <entry name="esp-only"><esp><encryption><member>aes-128-cbc</member></encryption></esp></entry>
        """))
        out = export_ipsec_crypto_profiles(root)
        assert out[0] == {"name": "minimal"}
        assert out[1] == {"name": "empty-lifetime"}
        assert out[2] == {"name": "textless-lifetime"}
        assert out[3] == {
            "name": "esp-only",
            "esp": {"encryption": ["aes-128-cbc"], "authentication": []},
        }

    def test_document_order_preserved(self):
        root = network_root(_profiles('<entry name="z-ipsec"/><entry name="a-ipsec"/>'))
        assert [p["name"] for p in export_ipsec_crypto_profiles(root)] == ["z-ipsec", "a-ipsec"]

    @pytest.mark.parametrize("unit", ["kb", "mb", "gb", "tb"])
    def test_lifesize_units(self, unit):
        root = network_root(_profiles(f"""
        <entry name="p"><lifesize><{unit}>4608</{unit}></lifesize></entry>
        """))
        assert export_ipsec_crypto_profiles(root) == [
            {"name": "p", "lifesize": {unit: 4608}}
        ]

    def test_lifesize_absent_or_empty_omitted(self):
        root = network_root(_profiles("""
        <entry name="absent"><lifetime><hours>8</hours></lifetime></entry>
        <entry name="empty"><lifesize/></entry>
        <entry name="textless"><lifesize><mb/></lifesize></entry>
        """))
        assert export_ipsec_crypto_profiles(root) == [
            {"name": "absent", "lifetime": {"hours": 8}},
            {"name": "empty"},
            {"name": "textless"},
        ]

    def test_contract_with_scm_sdk(self):
        pytest.importorskip("scm")
        from scm.models.network.ipsec_crypto_profile import IPsecCryptoProfileCreateModel

        root = network_root(_profiles("""
        <entry name="AssetWorks-AIM-IPSec-Crypto">
          <esp>
            <encryption><member>aes-256-gcm</member></encryption>
            <authentication><member>sha256</member></authentication>
          </esp>
          <dh-group>group14</dh-group>
          <lifetime><hours>8</hours></lifetime>
          <lifesize><mb>4608</mb></lifesize>
        </entry>
        """))
        profile = export_ipsec_crypto_profiles(root)[0]
        assert profile["lifesize"] == {"mb": 4608}
        IPsecCryptoProfileCreateModel(folder="vsys1", **profile)
