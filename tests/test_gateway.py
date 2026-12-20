"""The Gateway check's readers: Tor settings, Tor's services and the firewall."""

import unittest

from whonix_vmware import gateway


class ClientOnlyTest(unittest.TestCase):
    """The Gateway must be a Tor client only: never a relay, exit or bridge,
    and its firewall must accept no incoming connections."""

    def tor(self, text):
        return gateway.tor_relay_problems({"/etc/torrc.d/50_user.conf": text})

    def test_client_config_accepted(self):
        self.assertEqual(self.tor("SocksPort 9050\nControlPort 9052\n# ORPort 9001\nORPort 0\nDirPort 0\n"
                                  "ExitRelay 0\nBridgeRelay 0\nExitPolicy reject *:*\n"), [])

    def test_relay_settings_refused(self):
        for line in ("ORPort 9001", "orport 443", "ORPort [::]:9001 IPv6Only", "+ORPort 9001", "DirPort 80",
                     "ExitRelay 1", "BridgeRelay 1", "ExitPolicy accept *:443", "IPv6Exit 1",
                     "ServerTransportPlugin obfs4 exec /usr/bin/lyrebird", "  ORPort 9001  "):
            with self.subTest(line=line):
                self.assertTrue(self.tor(line + "\n"))

    def test_tab_separated_and_continued_settings_refused(self):
        for text in ("ORPort\t9001\n", "ExitRelay\t1\n", "BridgeRelay \t 1\n", "ORPort \\\n9001\n",
                     "ExitPolicy reject *:25, \\\n  accept *:*\n"):
            with self.subTest(text=text):
                self.assertTrue(self.tor(text))

    def test_tor_config_paths_from_units(self):
        unit = {"/etc/systemd/system/tor@default.service.d/x.conf":
                "[Service]\nExecStart=\nExecStart=/usr/bin/tor --defaults-torrc /opt/d \\\n  -f /opt/t\n",
                "/usr/lib/systemd/system/other.service": "[Service]\nExecStart=-/usr/sbin/tor\t-f /opt/u\n",
                "/usr/lib/systemd/system/x.service": "[Service]\nExecStart=/usr/bin/torsocks -f /opt/no\n"}
        self.assertEqual(sorted(gateway.tor_units(unit)[0]), ["/opt/d", "/opt/t", "/opt/u"])
        self.assertTrue(gateway.tor_units({"/x.service": "ExecStart=/usr/bin/tor\t--ORPort\t9001\n"})[1])

    def test_systemd_command_syntax(self):
        def check(line):
            return gateway.tor_units({"/etc/systemd/system/x.service": f"[Service]\n{line}\n"})
        refused = [
            'ExecStart="/usr/bin/tor" --ORPort 9001',          # quoted executable
            r"ExecStart=/usr/bin/\x74or --ORPort 9001",        # C escape
            "ExecStart=@/usr/bin/tor tor --ORPort 9001",       # @: next word is argv[0]
            "ExecStart=-+/usr/bin/tor --ORPort 9001",          # combined prefixes
            "ExecStart=tor --ORPort 9001",                     # bare name, found in the search path
            "ExecStart=/usr/bin/tor $OPTIONS",                 # variables can add any option
            "ExecStart=/usr/bin/tor ${OPTIONS}",
            "ExecStart=/usr/bin/tor -f /etc/%H.torrc",         # specifiers cannot be resolved offline
            'ExecStart=/bin/sh -c "exec tor --ORPort 9001"',   # started through another program
            "ExecStart=/usr/bin/env tor --ORPort 9001",
            'ExecStart=/usr/bin/tor "--ORPort 9001',           # unbalanced quote
        ]
        for line in refused:
            with self.subTest(line=line):
                self.assertTrue(check(line)[1])
        self.assertEqual(check('ExecStart=/usr/bin/tor -f "/opt/my torrc" --RunAsDaemon 0'),
                         (["/opt/my torrc"], []))
        self.assertEqual(check("ExecStart=:/usr/bin/tor --RunAsDaemon 0 $$X"), ([], []))  # ":": no variables
        self.assertEqual(check("ExecReload=/bin/kill -HUP ${MAINPID}"), ([], []))
        self.assertEqual(check("ExecStartPre=/usr/bin/install -o debian-tor -d /run/tor"), ([], []))

    def test_comments_inside_continued_command(self):
        # systemd skips comment lines inside a continued line and goes on reading.
        unit = {"/etc/systemd/system/x.service":
                "[Service]\nExecStart=/usr/bin/tor -f /opt/t \\\n# note\n; note\n  --ORPort 9001\n"}
        paths, problems = gateway.tor_units(unit)
        self.assertEqual(paths, ["/opt/t"])
        self.assertIn("--ORPort 9001", "; ".join(problems))

    def test_comments_inside_continued_tor_setting(self):
        # Checked both ways: as the end of the setting and as skipped.
        self.assertTrue(self.tor("ORPort \\\n# note\n9001\n"))

    def test_relay_on_tor_command_line_refused(self):
        unit = {"/etc/systemd/system/tor@default.service.d/x.conf":
                "[Service]\nExecStart=\nExecStart=/usr/bin/tor --defaults-torrc /x --ORPort 9001\n"}
        self.assertTrue(gateway.tor_units(unit)[1])
        clean = {"/usr/lib/systemd/system/tor@default.service":
                 "[Service]\nExecStart=/usr/bin/tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc "
                 "-f /etc/tor/torrc --RunAsDaemon 0\n"}
        self.assertEqual(gateway.tor_units(clean)[1], [])

    def firewall(self, text):
        return gateway.firewall_problems({"/etc/whonix_firewall.d/50_user.conf": text})

    def test_closed_firewall_accepted(self):
        self.assertEqual(self.firewall('GATEWAY_ALLOW_INCOMING_OR_PORT=0\n#EXTERNAL_OPEN_ALL=true\n'
                                       '#EXTERNAL_OPEN_PORTS+=" 22 "\nEXTERNAL_OPEN_PORTS=""\n'), [])

    def test_open_firewall_refused(self):
        for line in ("GATEWAY_ALLOW_INCOMING_OR_PORT=1", "GATEWAY_ALLOW_INCOMING_DIR_PORT=1",
                     "GATEWAY_ALLOW_INCOMING_SSH=1", "GATEWAY_ALLOW_INCOMING_FLASHPROXY=1",
                     'EXTERNAL_OPEN_PORTS+=" 22 "', "EXTERNAL_OPEN_PORTS=9050", "EXTERNAL_OPEN_ALL=true",
                     "  GATEWAY_ALLOW_INCOMING_OR_PORT=1"):
            with self.subTest(line=line):
                self.assertTrue(self.firewall(line + "\n"))


if __name__ == "__main__":
    unittest.main()
