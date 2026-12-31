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

    @pytest.mark.parametrize(
        ("unit", "value"),
        [
            ("kb", 1024),
            ("mb", 4608),
            ("gb", 10),
            ("tb", 2),
        ],
    )
    def test_lifesize_units(self, unit: str, value: int):
        root = network_root(_profiles(f"""
        <entry name="ipsec-lifesize-{unit}">
          <esp>
            <encryption><member>aes-256-cbc</member></encryption>
            <authentication><member>sha256</member></authentication>
          </esp>
          <dh-group>group14</dh-group>
          <lifetime><hours>8</hours></lifetime>
          <lifesize><{unit}>{value}</{unit}></lifesize>
        </entry>
        """))
        assert export_ipsec_crypto_profiles(root) == [{
            "name": f"ipsec-lifesize-{unit}",
            "esp": {
                "encryption": ["aes-256-cbc"],
                "authentication": ["sha256"],
            },
            "dh_group": "group14",
            "lifetime": {"hours": 8},
            "lifesize": {unit: value},
        }]

    def test_optional_fields_omitted(self):
        root = network_root(_profiles("""
        <entry name="minimal"/>
        <entry name="empty-lifetime"><lifetime/></entry>
        <entry name="textless-lifetime"><lifetime><hours/></lifetime></entry>
        <entry name="empty-lifesize"><lifesize/></entry>
        <entry name="textless-lifesize"><lifesize><mb/></lifesize></entry>
        <entry name="esp-only"><esp><encryption><member>aes-128-cbc</member></encryption></esp></entry>
        """))
        out = export_ipsec_crypto_profiles(root)
        assert out[0] == {"name": "minimal"}
        assert out[1] == {"name": "empty-lifetime"}
        assert out[2] == {"name": "textless-lifetime"}
        assert out[3] == {"name": "empty-lifesize"}
        assert out[4] == {"name": "textless-lifesize"}
        assert out[5] == {
            "name": "esp-only",
            "esp": {"encryption": ["aes-128-cbc"], "authentication": []},
        }

    def test_document_order_preserved(self):
        root = network_root(_profiles('<entry name="z-ipsec"/><entry name="a-ipsec"/>'))
        assert [p["name"] for p in export_ipsec_crypto_profiles(root)] == ["z-ipsec", "a-ipsec"]

    def test_contract_with_scm_sdk(self):
        pytest.importorskip("scm")
        from scm.models.network.ipsec_crypto_profile import IPsecCryptoProfileCreateModel

        root = network_root(_profiles("""
        <entry name="AssetWorks-AIM-IPSec-Crypto">
          <esp>
            <encryption><member>aes-256-cbc</member></encryption>
            <authentication><member>sha256</member></authentication>
          </esp>
          <dh-group>group14</dh-group>
          <lifetime><hours>8</hours></lifetime>
          <lifesize><mb>4608</mb></lifesize>
        </entry>
        <entry name="ipsec-gb">
          <esp>
            <encryption><member>aes-256-gcm</member></encryption>
            <authentication><member>sha256</member></authentication>
          </esp>
          <dh-group>group19</dh-group>
          <lifetime><seconds>3600</seconds></lifetime>
          <lifesize><gb>5</gb></lifesize>
        </entry>
        <entry name="ipsec-no-lifesize">
          <esp>
            <encryption><member>aes-128-cbc</member></encryption>
            <authentication><member>sha1</member></authentication>
          </esp>
          <dh-group>group2</dh-group>
          <lifetime><hours>1</hours></lifetime>
        </entry>
        """))
        exported = export_ipsec_crypto_profiles(root)
        assert exported[0]["lifesize"] == {"mb": 4608}
        assert exported[1]["lifesize"] == {"gb": 5}
        assert "lifesize" not in exported[2]
        for profile in exported:
            model = IPsecCryptoProfileCreateModel(folder="vsys1", **profile)
            assert model.lifesize == profile.get("lifesize")
