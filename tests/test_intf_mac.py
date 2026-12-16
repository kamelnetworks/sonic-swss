from swsscommon import swsscommon

import ipaddress
import time
import json

from dvslib.dvs_common import wait_for_result

class TestRouterInterfaceMac(object):
    def add_ip_address(self, dvs, interface, ip):
        tbl = swsscommon.Table(dvs.cdb, "INTERFACE")
        fvs = swsscommon.FieldValuePairs([("mac_addr", "00:00:00:00:00:00")])
        tbl.set(interface, fvs)
        fvs = swsscommon.FieldValuePairs([("NULL", "NULL")])
        tbl.set(interface + "|" + ip, fvs)
        time.sleep(1)

    def remove_ip_address(self, dvs, interface, ip):
        tbl = swsscommon.Table(dvs.cdb, "INTERFACE")
        tbl._del(interface + "|" + ip);
        tbl.hdel(interface, "mac_addr")
        time.sleep(1)

    def set_mac(self, dvs, interface, mac):
        tbl = swsscommon.Table(dvs.cdb, "INTERFACE")
        fvs = swsscommon.FieldValuePairs([("mac_addr", mac)])
        tbl.set(interface, fvs)
        time.sleep(1)

    def remove_mac(self, dvs, interface):
        tbl = swsscommon.Table(dvs.cdb, "INTERFACE")
        tbl.hdel(interface, "mac_addr")
        time.sleep(1)

    def find_mac(self, dvs, interface, mac):
        port_oid = dvs.asicdb.portnamemap[interface]

        tbl = swsscommon.Table(dvs.adb, "ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE")
        intf_entries = tbl.getKeys()
        for key in intf_entries:
            (status, fvs) = tbl.get(key)
            assert status == True
            values = dict(fvs)
            if "SAI_ROUTER_INTERFACE_TYPE_PORT" != values["SAI_ROUTER_INTERFACE_ATTR_TYPE"]:
                continue
            if port_oid == values["SAI_ROUTER_INTERFACE_ATTR_PORT_ID"] and mac == values["SAI_ROUTER_INTERFACE_ATTR_SRC_MAC_ADDRESS"]:
                return True
        return False

    def test_InterfaceSetMac(self, dvs, testlog):
        dvs.setup_db()

        # assign IP to interface
        self.add_ip_address(dvs, "Ethernet8", "10.0.0.4/31")

        # set MAC to interface
        self.set_mac(dvs, "Ethernet8", "6C:EC:5A:11:22:33")

        # check application database
        tbl = swsscommon.Table(dvs.pdb, "INTF_TABLE")
        (status, fvs) = tbl.get("Ethernet8")
        assert status == True
        values = dict(fvs)
        assert values["mac_addr"] == "6C:EC:5A:11:22:33"

        time.sleep(3)

        # check ASIC router interface database
        src_mac_addr_found = self.find_mac(dvs, "Ethernet8", "6C:EC:5A:11:22:33")
        assert src_mac_addr_found == True

        # remove IP from interface
        self.remove_ip_address(dvs, "Ethernet8", "10.0.0.4/31")

        # remove MAC from interface
        self.remove_mac(dvs, "Ethernet8")

    def test_InterfaceChangeMac(self, dvs, testlog):
        dvs.setup_db()

        # assign IP to interface
        self.add_ip_address(dvs, "Ethernet12", "12.0.0.4/31")

        # set MAC to interface
        self.set_mac(dvs, "Ethernet12", "6C:EC:5A:22:33:44")

        # change interface MAC
        self.set_mac(dvs, "Ethernet12", "6C:EC:5A:33:44:55")

        # check application database
        tbl = swsscommon.Table(dvs.pdb, "INTF_TABLE")
        (status, fvs) = tbl.get("Ethernet12")
        assert status == True
        values = dict(fvs)
        assert values["mac_addr"] == "6C:EC:5A:33:44:55"
        
        time.sleep(3)

        # check ASIC router interface database
        src_mac_addr_found = self.find_mac(dvs, "Ethernet12", "6C:EC:5A:33:44:55")
        assert src_mac_addr_found == True

        # remove IP from interface
        self.remove_ip_address(dvs, "Ethernet12", "12.0.0.4/31")

        # remove MAC from interface
        self.remove_mac(dvs, "Ethernet12")

def test_vlan_mtu_preserves_distinct_svi_mac(dvs):
    config = dvs.get_config_db()
    app = dvs.get_app_db()
    asic = dvs.get_asic_db()
    vlan = "Vlan332"
    other_vlan = "Vlan333"
    other_mac = "02:00:00:00:03:35"
    latest_other_mac = "02:00:00:00:03:36"
    port = "Ethernet0"
    member = f"{vlan}|{port}"
    base_mac = "02:00:00:00:03:32"
    override_mac = "02:00:00:00:03:33"
    latest_base = "02:00:00:00:03:34"
    system_mac = config.get_entry("DEVICE_METADATA", "localhost")["mac"].lower()
    vlan_table = "ASIC_STATE:SAI_OBJECT_TYPE_VLAN"
    rif_table = "ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE"
    old_admin = config.get_entry("PORT", port)["admin_status"]

    def find_asic_key(table, field, value):
        def find():
            for key in asic.get_keys(table):
                if asic.get_entry(table, key).get(field) == value:
                    return True, key
            return False, None

        return wait_for_result(find)[1]

    def eui64_link_local(mac):
        octets = bytearray.fromhex(mac.replace(":", ""))
        octets[0] ^= 0x02
        return ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + octets[:3] + b"\xff\xfe" + octets[3:]).compressed

    def check_svi_untouched(action):
        # A flap can regenerate the same addresses. The counter catches both an
        # admin down/up of the SVI and a carrier loss from the bridge below it.
        def carrier_changes():
            rc, output = dvs.runcmd(f"cat /sys/class/net/{vlan}/carrier_changes")
            assert rc == 0, output
            return int(output)

        before = carrier_changes()
        action()
        assert carrier_changes() == before

    def check_bridge_fdb(vid, mac):
        # A MAC other than the system's needs the bridge's local entry for its
        # VLAN, as the system MAC has. Without it the kernel treats the SVI
        # MAC as unknown unicast and floods it out of the member ports. Only
        # the effective MAC may have one.
        def read_fdb():
            rc, output = dvs.runcmd("bridge -j fdb show dev Bridge")
            if rc:
                return False, output
            local = {entry["mac"].lower() for entry in json.loads(output)
                     if entry.get("vlan") == vid and entry.get("master") == "Bridge"
                     and "permanent" in entry.get("state", "permanent")}
            return local - {system_mac} == ({mac} - {system_mac}), local

        wait_for_result(read_fdb)

    def check_svi(mtu, vlan_mac, svi_mac):
        app.wait_for_field_match("VLAN_TABLE", vlan, {"mtu": str(mtu), "mac": vlan_mac})
        check_bridge_fdb(332, svi_mac)

        def read_rif():
            fields = asic.get_entry(rif_table, rif_oid)
            matches = (fields.get("SAI_ROUTER_INTERFACE_ATTR_MTU") == str(mtu)
                       and fields.get("SAI_ROUTER_INTERFACE_ATTR_SRC_MAC_ADDRESS", "").lower() == svi_mac)
            return matches, fields

        wait_for_result(read_rif)

        def read_linux_svi():
            rc, output = dvs.runcmd(f"ip -j address show dev {vlan}")
            if rc:
                return False, output
            link = json.loads(output)[0]
            addresses = [addr["local"] for addr in link.get("addr_info", [])
                         if addr["family"] == "inet6" and addr["scope"] == "link"
                         and not addr.get("tentative") and not addr.get("dadfailed")]
            matches = link["mtu"] == mtu and link["address"] == svi_mac and bool(addresses)
            # The link-local follows the effective MAC, override or base.
            matches = matches and eui64_link_local(svi_mac) in addresses
            return matches, (link["address"], addresses)

        _, (_, addresses) = wait_for_result(read_linux_svi)
        return eui64_link_local(svi_mac)

    def check_other_vlan(mac):
        app.wait_for_field_match("VLAN_TABLE", other_vlan, {"mac": mac})
        check_bridge_fdb(333, mac)

        def read_link():
            rc, output = dvs.runcmd(f"ip -j link show dev {other_vlan}")
            return not rc and json.loads(output)[0]["address"] == mac, output

        wait_for_result(read_link)

    def check_peer_ping(address, expected_mac=None):
        peer = dvs.servers[0]
        if expected_mac:
            assert peer.runcmd(f"ip -6 neigh flush to {address} dev eth0") == 0

        def ping():
            rc = peer.runcmd(f"ping -6 -I eth0 -c 1 -W 1 {address}")
            return rc == 0, rc

        wait_for_result(ping)
        if expected_mac:
            neighbors = json.loads(peer.runcmd_output(f"ip -j -6 neigh show to {address} dev eth0"))
            assert any(entry.get("lladdr") == expected_mac for entry in neighbors)

    rif_oid = None
    vlan_oid = None
    try:
        config.create_entry("VLAN", vlan, {"vlanid": "332", "mac": base_mac, "mtu": "9100"})
        config.create_entry("VLAN_MEMBER", member, {"tagging_mode": "untagged"})
        config.update_entry("PORT", port, {"admin_status": "up"})
        config.create_entry("VLAN_INTERFACE", vlan, {"mac_addr": override_mac, "ipv6_use_link_local_only": "enable"})
        vlan_oid = find_asic_key(vlan_table, "SAI_VLAN_ATTR_VLAN_ID", "332")
        rif_oid = find_asic_key(rif_table, "SAI_ROUTER_INTERFACE_ATTR_VLAN_ID", vlan_oid)
        link_local = check_svi(9100, base_mac, override_mac)
        check_peer_ping(link_local)

        config.update_entry("VLAN", vlan, {"mtu": "9000"})
        assert check_svi(9000, base_mac, override_mac) == link_local
        check_peer_ping(link_local)

        config.delete_field("VLAN", vlan, "mtu")
        assert check_svi(9100, base_mac, override_mac) == link_local
        check_peer_ping(link_local)

        def change_own_base():
            config.update_entry("VLAN", vlan, {"mac": latest_base})
            assert check_svi(9100, latest_base, override_mac) == link_local

        check_svi_untouched(change_own_base)

        def change_other_base():
            for mac in (other_mac, latest_other_mac):
                config.update_entry("VLAN", other_vlan, {"mac": mac})
                check_other_vlan(mac)
                assert check_svi(9100, latest_base, override_mac) == link_local

        config.create_entry("VLAN", other_vlan, {"vlanid": "333"})
        check_other_vlan(system_mac)
        check_svi_untouched(change_other_base)
        check_peer_ping(link_local)

        config.delete_field("VLAN_INTERFACE", vlan, "mac_addr")
        app.wait_for_field_match("INTF_TABLE", vlan, {"mac_addr": "00:00:00:00:00:00"})
        check_peer_ping(check_svi(9100, latest_base, latest_base), latest_base)

        # A subsequent MTU change still uses the inherited base on the same RIF.
        config.update_entry("VLAN", vlan, {"mtu": "9000"})
        check_svi(9000, latest_base, latest_base)
        config.delete_field("VLAN", vlan, "mtu")
        check_svi(9100, latest_base, latest_base)

        # Delete the base under an active override, then re-add that same base
        # after the retained SVI has started inheriting the system MAC.
        config.update_entry("VLAN_INTERFACE", vlan, {"mac_addr": override_mac})
        check_svi(9100, latest_base, override_mac)
        config.delete_field("VLAN", vlan, "mac")
        check_svi(9100, system_mac, override_mac)
        config.delete_field("VLAN_INTERFACE", vlan, "mac_addr")
        app.wait_for_field_match("INTF_TABLE", vlan, {"mac_addr": "00:00:00:00:00:00"})
        check_peer_ping(check_svi(9100, system_mac, system_mac), system_mac)

        config.update_entry("VLAN", vlan, {"mac": latest_base})
        check_peer_ping(check_svi(9100, latest_base, latest_base), latest_base)
    finally:
        config.delete_entry("VLAN_INTERFACE", vlan)
        if rif_oid:
            asic.wait_for_deleted_entry(rif_table, rif_oid)
        config.delete_entry("VLAN_MEMBER", member)
        config.delete_entry("VLAN", vlan)
        config.delete_entry("VLAN", other_vlan)
        config.update_entry("PORT", port, {"admin_status": old_admin})
        if vlan_oid:
            asic.wait_for_deleted_entry(vlan_table, vlan_oid)
        # Deleting a VLAN must not leave its MAC entries in the bridge.
        check_bridge_fdb(332, system_mac)
        check_bridge_fdb(333, system_mac)


class TestLagRouterInterfaceMac(object):
    def create_port_channel(self, dvs, alias):
        tbl = swsscommon.Table(dvs.cdb, "PORTCHANNEL")
        fvs = swsscommon.FieldValuePairs([("admin_status", "up"),
                                          ("mtu", "9100")])
        tbl.set(alias, fvs)
        time.sleep(1)

    def remove_port_channel(self, dvs, alias):
        tbl = swsscommon.Table(dvs.cdb, "PORTCHANNEL")
        tbl._del(alias)
        time.sleep(1)

    def add_port_channel_members(self, dvs, lag, members):
        tbl = swsscommon.Table(dvs.cdb, "PORTCHANNEL_MEMBER")
        fvs = swsscommon.FieldValuePairs([("NULL", "NULL")])
        for member in members:
            tbl.set(lag + "|" + member, fvs)
            time.sleep(1)

    def remove_port_channel_members(self, dvs, lag, members):
        tbl = swsscommon.Table(dvs.cdb, "PORTCHANNEL_MEMBER")
        for member in members:
            tbl._del(lag + "|" + member)
            time.sleep(1)

    def add_ip_address(self, dvs, interface, ip):
        tbl = swsscommon.Table(dvs.cdb, "PORTCHANNEL_INTERFACE")
        fvs = swsscommon.FieldValuePairs([("mac_addr", "00:00:00:00:00:00")])
        tbl.set(interface, fvs)
        fvs = swsscommon.FieldValuePairs([("NULL", "NULL")])
        tbl.set(interface + "|" + ip, fvs)
        time.sleep(1)

    def remove_ip_address(self, dvs, interface, ip):
        tbl = swsscommon.Table(dvs.cdb, "PORTCHANNEL_INTERFACE")
        tbl._del(interface + "|" + ip);
        tbl.hdel(interface, "mac_addr")
        time.sleep(1)

    def set_mac(self, dvs, interface, mac):
        tbl = swsscommon.Table(dvs.cdb, "PORTCHANNEL_INTERFACE")
        fvs = swsscommon.FieldValuePairs([("mac_addr", mac)])
        tbl.set(interface, fvs)
        time.sleep(1)

    def remove_mac(self, dvs, interface):
        tbl = swsscommon.Table(dvs.cdb, "PORTCHANNEL_INTERFACE")
        tbl.hdel(interface, "mac_addr")
        time.sleep(1)

    def find_mac(self, dvs, lag_oid, mac):
        tbl = swsscommon.Table(dvs.adb, "ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE")
        intf_entries = tbl.getKeys()

        for key in intf_entries:
            (status, fvs) = tbl.get(key)
            assert status == True
            values = dict(fvs)
            if "SAI_ROUTER_INTERFACE_TYPE_PORT" != values["SAI_ROUTER_INTERFACE_ATTR_TYPE"]:
                continue
            if lag_oid == values["SAI_ROUTER_INTERFACE_ATTR_PORT_ID"] and mac == values["SAI_ROUTER_INTERFACE_ATTR_SRC_MAC_ADDRESS"]:
                return True
        return False

    def test_InterfaceSetMac(self, dvs, testlog):
        dvs.setup_db()

        # create port channel
        self.create_port_channel(dvs, "PortChannel001")

        # assign IP to interface
        self.add_ip_address(dvs, "PortChannel001", "30.0.0.4/31")

        # set MAC to interface
        self.set_mac(dvs, "PortChannel001", "6C:EC:5A:11:22:33")

        # check application database
        tbl = swsscommon.Table(dvs.pdb, "INTF_TABLE")
        (status, fvs) = tbl.get("PortChannel001")
        assert status == True
        values = dict(fvs)
        assert values["mac_addr"] == "6C:EC:5A:11:22:33"

        # get PortChannel oid; When sonic-swss pr885 is complete, you can get oid directly from COUNTERS_LAG_NAME_MAP, which would be better.
        lag_tbl = swsscommon.Table(dvs.adb, "ASIC_STATE:SAI_OBJECT_TYPE_LAG")
        lag_entries = lag_tbl.getKeys()
        # At this point there should be only one lag in the system, which is PortChannel001.
        assert len(lag_entries) == 1
        lag_oid = lag_entries[0]

        time.sleep(3)

        # check ASIC router interface database
        src_mac_addr_found = self.find_mac(dvs, lag_oid, "6C:EC:5A:11:22:33")
        assert src_mac_addr_found == True

        # remove IP from interface
        self.remove_ip_address(dvs, "PortChannel001", "30.0.0.4/31")

        # remove MAC from interface
        self.remove_mac(dvs, "PortChannel001")

        # remove port channel
        self.remove_port_channel(dvs, "PortChannel001")

    def test_InterfaceChangeMac(self, dvs, testlog):
        dvs.setup_db()

        # create port channel
        self.create_port_channel(dvs, "PortChannel002")

        # assign IP to interface
        self.add_ip_address(dvs, "PortChannel002", "32.0.0.4/31")

        # set MAC to interface
        self.set_mac(dvs, "PortChannel002", "6C:EC:5A:22:33:44")

        # change interface MAC
        self.set_mac(dvs, "PortChannel002", "6C:EC:5A:33:44:55")

        # check application database
        tbl = swsscommon.Table(dvs.pdb, "INTF_TABLE")
        (status, fvs) = tbl.get("PortChannel002")
        assert status == True
        values = dict(fvs)
        assert values["mac_addr"] == "6C:EC:5A:33:44:55"

        # get PortChannel oid; When sonic-swss pr885 is complete, you can get oid directly from COUNTERS_LAG_NAME_MAP, which would be better.
        lag_tbl = swsscommon.Table(dvs.adb, "ASIC_STATE:SAI_OBJECT_TYPE_LAG")
        lag_entries = lag_tbl.getKeys()
        # At this point there should be only one lag in the system, which is PortChannel002.
        assert len(lag_entries) == 1
        lag_oid = lag_entries[0]
        
        time.sleep(3)

        # check ASIC router interface database
        src_mac_addr_found = self.find_mac(dvs, lag_oid, "6C:EC:5A:33:44:55")
        assert src_mac_addr_found == True

        # remove IP from interface
        self.remove_ip_address(dvs, "PortChannel002", "32.0.0.4/31")

        # remove MAC from interface
        self.remove_mac(dvs, "PortChannel002")

        # remove port channel
        self.remove_port_channel(dvs, "PortChannel002")


# Add Dummy always-pass test at end as workaroud
# for issue when Flaky fail on final test it invokes module tear-down before retrying
def test_nonflaky_dummy():
    pass
