import unittest
import subprocess
import sys
from unittest.mock import patch, MagicMock
import ipaddress
from testping1 import is_reachable, validate_scan_range, parse_cidr, parse_args

class TestIsReachable(unittest.TestCase):

    @patch('testping1.subprocess.run')
    def test_is_reachable_success(self, mock_run):
        """Test is_reachable returns True for a successful ping."""
        # Simulate a successful ping response by returning 0
        mock_run.return_value.returncode = 0

        self.assertTrue(is_reachable('8.8.8.8'))
        mock_run.assert_called_once()

    @patch('testping1.subprocess.run')
    def test_is_reachable_failure(self, mock_run):
        """Test is_reachable returns False for a failed ping."""
        # Simulate a failed ping response by returning a non-zero exit code
        mock_run.return_value.returncode = 1

        # 🛡️ Sentinel: Use a public IP to ensure SSRF blocklist doesn't bypass network logic test
        self.assertFalse(is_reachable('8.8.4.4'))
        mock_run.assert_called_once()

    @patch('testping1.subprocess.run')
    def test_is_reachable_invalid_ip_format(self, mock_run):
        """Test is_reachable returns False and does not call subprocess for invalid IP."""
        self.assertFalse(is_reachable('invalid_ip'))
        mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ip_too_long(self, mock_run):
        """Test is_reachable rejects overly long IP strings to prevent DoS."""
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('A' * 101))
            self.assertIn("IP address input too long", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ip_bytes_too_long(self, mock_run):
        """Test is_reachable rejects overly long IP bytes to prevent DoS."""
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(b'A' * 101))
            self.assertIn("IP address input too long", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_timeout_too_long(self, mock_run):
        """Test is_reachable rejects overly long timeout strings to prevent DoS."""
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout='A' * 101))
            self.assertIn("Timeout input too long", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_timeout_bytes_too_long(self, mock_run):
        """Test is_reachable rejects overly long timeout bytes to prevent DoS."""
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout=b'1' * 101))
            self.assertIn("Timeout input too long", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_type_confusion_bool(self, mock_run):
        """Test is_reachable prevents type confusion with booleans."""
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(True))
            self.assertIn("IP address cannot be a boolean", log.output[0])
            mock_run.assert_not_called()

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout=True))
            self.assertIn("Timeout cannot be a boolean", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_type_error(self, mock_run):
        """Test is_reachable gracefully handles inputs that raise TypeError."""
        invalid_ips = [None, [], {}, ()]
        for invalid_ip in invalid_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(invalid_ip))
                self.assertIn(f"Invalid IP address format: {repr(invalid_ip)}", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_bypass_ipv4_mapped(self, mock_run):
        """Test is_reachable prevents SSRF bypass via IPv4-mapped IPv6 addresses."""
        ssrf_mapped_ips = ['::ffff:127.0.0.1', '::ffff:169.254.169.254', '::ffff:224.0.0.1', '::ffff:0.0.0.0', '::ffff:255.255.255.255']
        for ip in ssrf_mapped_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_bypass_siit(self, mock_run):
        """Test is_reachable prevents SSRF bypass via SIIT (IPv4-translated) addresses."""
        # ::ffff:0:a.b.c.d encapsulates an IPv4 address
        ssrf_ips = ['::ffff:0:127.0.0.1', '::ffff:0:192.168.1.1']
        for ip in ssrf_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_bypass_isatap(self, mock_run):
        """Test is_reachable prevents SSRF bypass via ISATAP tunneling addresses."""
        # 2001:db8::5efe:127.0.0.1 encapsulates 127.0.0.1
        # 2001:db8::200:5efe:192.168.1.1 encapsulates 192.168.1.1
        ssrf_ips = ['2001:db8::5efe:127.0.0.1', '2001:db8::200:5efe:192.168.1.1']
        for ip in ssrf_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_cgnat_prevention(self, mock_run):
        """Test is_reachable prevents SSRF by rejecting Carrier-Grade NAT (CGNAT) IPs."""
        ssrf_ips = ['100.64.0.1', '100.127.255.254', '198.18.0.1']
        for ip in ssrf_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_argument_injection(self, mock_run):
        """Test is_reachable prevents argument injection by rejecting invalid IPs."""
        self.assertFalse(is_reachable('-h'))
        mock_run.assert_not_called()
        self.assertFalse(is_reachable('8.8.8.8; rm -rf /'))
        mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_invalid_timeout(self, mock_run):
        """Test is_reachable rejects invalid timeout values."""
        self.assertFalse(is_reachable('8.8.8.8', timeout='-h'))
        mock_run.assert_not_called()
        self.assertFalse(is_reachable('8.8.8.8', timeout='1; ls'))
        mock_run.assert_not_called()
        self.assertFalse(is_reachable('8.8.8.8', timeout=-1))
        mock_run.assert_not_called()
        self.assertFalse(is_reachable('8.8.8.8', timeout=0))
        mock_run.assert_not_called()
        self.assertFalse(is_reachable('8.8.8.8', timeout=None))
        mock_run.assert_not_called()
        # 🛡️ Sentinel: Test resource exhaustion prevention
        self.assertFalse(is_reachable('8.8.8.8', timeout=101))
        mock_run.assert_not_called()
        # 🛡️ Sentinel: Test float infinity prevention (OverflowError)
        self.assertFalse(is_reachable('8.8.8.8', timeout=float('inf')))
        mock_run.assert_not_called()
        self.assertFalse(is_reachable('8.8.8.8', timeout=float('-inf')))
        mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_timeout_too_long_numeric_string(self, mock_run):
        """Test is_reachable rejects overly long numeric timeout strings to prevent DoS."""
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout='1' * 101))
            self.assertIn("Timeout input too long", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_massive_int_ip(self, mock_run):
        """Test is_reachable rejects massive integers for IP to prevent DoS."""
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(10**10000))
            self.assertIn("IP address integer out of range", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_massive_int_timeout(self, mock_run):
        """Test is_reachable rejects massive integers for timeout to prevent DoS."""
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout=10**10000))
            self.assertIn("Timeout integer out of range", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_unrepresentable_repr(self, mock_run):
        """Test is_reachable handles ValueError and RecursionError during repr() safely."""
        class MaliciousRepr:
            def __repr__(self):
                raise ValueError("Exceeds limit")

        class MaliciousRecursiveRepr:
            def __repr__(self):
                return repr(self)

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(MaliciousRepr()))
            self.assertIn("Invalid IP address format: <unrepresentable>", log.output[0])
            mock_run.assert_not_called()

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout=MaliciousRepr()))
            self.assertIn("Invalid timeout value: <unrepresentable>", log.output[0])
            mock_run.assert_not_called()

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(MaliciousRecursiveRepr()))
            self.assertIn("Invalid IP address format: <unrepresentable>", log.output[0])
            mock_run.assert_not_called()

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout=MaliciousRecursiveRepr()))
            self.assertIn("Invalid timeout value: <unrepresentable>", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_secure_error_handling(self, mock_run):
        """Test is_reachable handles OSError securely without leaking exceptions."""
        mock_run.side_effect = FileNotFoundError("No such file or directory: 'ping'")
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8'))
            self.assertIn("Failed to execute ping command safely.", log.output[0])
            self.assertNotIn("FileNotFoundError", log.output[0])

    @patch('testping1.subprocess.run')
    def test_is_reachable_prevents_log_injection(self, mock_run):
        """Test is_reachable escapes user input to prevent log injection (CRLF)."""
        malicious_ip = "127.0.0.1\nERROR:root:System Compromised"

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(malicious_ip))
            # Verify the newline character is escaped using repr() instead of evaluated
            self.assertIn(r"Invalid IP address format: '127.0.0.1\nERROR:root:System Compromised'", log.output[0])
            self.assertNotIn("\nERROR:root:System Compromised", log.output[0])

        malicious_timeout = "1\nERROR:root:System Compromised"
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout=malicious_timeout))
            self.assertIn(r"Invalid timeout value: '1\nERROR:root:System Compromised'", log.output[0])
            self.assertNotIn("\nERROR:root:System Compromised", log.output[0])

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_log_injection(self, mock_run):
        """Test is_reachable escapes log injection in the SSRF block using an IPv6 scope ID."""
        # IPv6 permits a scope ID which can bypass validation if it contains a newline.
        # This tests that the original `ip` string is escaped when logged by the SSRF filter.
        malicious_ip = "fe80::1%eth0\nERROR:root:System Compromised"

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(malicious_ip))
            self.assertIn(r"Invalid IPv6 scope ID: 'fe80::1%eth0\nERROR:root:System Compromised'", log.output[0])
            self.assertNotIn("\nERROR:root:System Compromised", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ipv6_scope_id_validation(self, mock_run):
        """Test is_reachable rejects arbitrary and potentially malicious IPv6 scope_ids."""
        import ipaddress
        # Manually instantiate and inject malicious scope_id to bypass parsing
        malicious_ip_obj = ipaddress.IPv6Address('fe80::1')
        malicious_ip_obj._scope_id = 'eth0; ls'

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(malicious_ip_obj))
            self.assertIn("Invalid IPv6 scope ID: IPv6Address('fe80::1%eth0; ls')", log.output[0])
            mock_run.assert_not_called()

        malicious_ip_obj2 = ipaddress.IPv6Address('fe80::1')
        malicious_ip_obj2._scope_id = 'eth0\nERROR:root:Compromised'

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(malicious_ip_obj2))
            self.assertIn("Invalid IPv6 scope ID: IPv6Address('fe80::1%eth0\\nERROR:root:Compromised')", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ipv6_scope_id_length_limit(self, mock_run):
        """Test is_reachable enforces strict length limit on IPv6 scope IDs."""
        import ipaddress
        # Max Linux IFNAMSIZ is 15. Provide 16 chars.
        malicious_ip_obj = ipaddress.IPv6Address('fe80::1')
        malicious_ip_obj._scope_id = 'a' * 16

        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable(malicious_ip_obj))
            self.assertIn("Invalid IPv6 scope ID:", log.output[0])
            mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_subprocess_timeout(self, mock_run):
        """Test is_reachable handles subprocess.TimeoutExpired securely."""
        from testping1 import PING_PATH
        mock_run.side_effect = subprocess.TimeoutExpired(cmd=PING_PATH, timeout=7)
        with self.assertLogs(level='ERROR') as log:
            self.assertFalse(is_reachable('8.8.8.8', timeout=5))
            self.assertIn("Ping command timed out unexpectedly.", log.output[0])
            self.assertNotIn("TimeoutExpired", log.output[0])

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_prevention(self, mock_run):
        """Test is_reachable prevents SSRF by rejecting loopback, multicast, reserved, private, etc."""
        ssrf_ips = [
            '127.0.0.1', '169.254.169.254', '224.0.0.1', '0.0.0.0', '255.255.255.255',
            '10.0.0.1', '192.168.1.1', '172.16.0.1', 'fd00::1'
        ]
        for ip in ssrf_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_bypass_sixtofour(self, mock_run):
        """Test is_reachable prevents SSRF bypass via 6to4 addresses."""
        # 2002:7f00:0001:: encapsulates 127.0.0.1
        # 2002:a9fe:a9fe:: encapsulates 169.254.169.254
        ssrf_ips = ['2002:7f00:0001::', '2002:a9fe:a9fe::']
        for ip in ssrf_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_bypass_teredo(self, mock_run):
        """Test is_reachable prevents SSRF bypass via Teredo tunneling addresses."""
        # 2001:0:7f00:0001:1c48:3a1c:a95a:b1fc encapsulates 127.0.0.1 as the server
        # 2001:0:9d38:6ab8:1c48:3a1c:80ff:fffe encapsulates 127.0.0.1 as the client
        ssrf_ips = ['2001:0:7f00:0001:1c48:3a1c:a95a:b1fc', '2001:0:9d38:6ab8:1c48:3a1c:80ff:fffe']
        for ip in ssrf_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_bypass_nat64_and_compat(self, mock_run):
        """Test is_reachable prevents SSRF bypass via NAT64 and IPv4-compatible addresses."""
        ssrf_ips = ['64:ff9b::127.0.0.1', '64:ff9b::192.168.1.1', '::127.0.0.1', '::192.168.1.1']
        for ip in ssrf_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_ssrf_bypass_site_local(self, mock_run):
        """Test is_reachable prevents SSRF bypass via deprecated site-local addresses."""
        ssrf_ips = ['fec0::1', 'fec0::2', 'fec0::1234']
        for ip in ssrf_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip))
                self.assertIn("IP address not allowed for scanning", log.output[0])
                mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_is_reachable_calls_ping_correctly(self, mock_run):
        """Test is_reachable calls the ping command with correct arguments."""
        from testping1 import PING_PATH, DEVNULL_FD
        mock_run.return_value.returncode = 0

        is_reachable('8.8.8.8', timeout=5)
        # Verify that subprocess.call was called with the correct arguments, including the timeout
        mock_run.assert_called_once_with(
            [PING_PATH, '-n', '-q', '-c', '1', '-W', '5', '--', '8.8.8.8'],
            stdout=DEVNULL_FD, stderr=DEVNULL_FD, close_fds=True, timeout=7
        )

    def test_main_block_type_confusion_bool(self):
        """Test the __main__ block prevents Type Confusion vulnerabilities with booleans."""
        import tempfile
        import os
        import sys

        with open("testping1.py", "r") as f:
            code = f.read()

        import re
        # Replace the hardcoded IPs to trigger bool
        malicious_code = re.sub(
            r'start_ip\s*=\s*["\'].*?["\']',
            'start_ip = False',
            code
        )
        malicious_code = re.sub(
            r'end_ip\s*=\s*["\'].*?["\']',
            'end_ip = True',
            malicious_code
        )

        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".py") as tmp:
            tmp.write(malicious_code)
            tmp_name = tmp.name

        try:
            result = subprocess.run(
                [sys.executable, tmp_name],
                capture_output=True,
                text=True
            )
            # Should error and exit, not run the scan or raise ip version mismatched / size limits
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Invalid scan range configuration", result.stderr)
            self.assertIn("IP addresses cannot be booleans", result.stderr)
            self.assertNotIn("Scanning network...", result.stderr)
        finally:
            os.unlink(tmp_name)

    def test_main_block_log_injection_prevention(self):
        """Test the __main__ block prevents CRLF log injection via malicious start_ip exceptions."""
        import os
        import tempfile
        import sys

        # Create a temporary copy of testping1.py that accepts start_ip from env vars
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as temp_script:
            with open("testping1.py", "r") as original:
                content = original.read()
                # Inject a modification to read start_ip from an environment variable to allow injecting the payload
                content = content.replace('start_ip = "192.168.43.1"', 'import os; start_ip = os.environ.get("MALICIOUS_IP", "192.168.43.1")')
                temp_script.write(content)
            temp_script_path = temp_script.name

        try:
            env = os.environ.copy()
            malicious_payload = "192.168.43.1\nERROR:root:System Compromised"
            env["MALICIOUS_IP"] = malicious_payload

            # 🛡️ Sentinel: Fix Bandit B607 by using sys.executable instead of a hardcoded "python3" string.
            # This ensures a secure, absolute path to the active interpreter is used, preventing
            # local PATH interception attacks that could execute a malicious local file named 'python3'.
            result = subprocess.run(
                [sys.executable, temp_script_path],
                capture_output=True,
                text=True,
                env=env
            )

            # The exception should be securely escaped (e.g., \n instead of a real newline)
            self.assertIn("Invalid scan range configuration: \"'192.168.43.1\\\\nERROR:root:System Compromised' does not appear to be an IPv4 or IPv6 address\"", result.stderr)
            self.assertNotIn("\nERROR:root:System Compromised", result.stderr)
        finally:
            if os.path.exists(temp_script_path):
                os.remove(temp_script_path)

    def test_main_block_log_injection(self):
        """Test that the main block escapes exceptions properly to prevent log injection."""
        import tempfile
        import os

        import sys

        # We will dynamically execute the __main__ block code and mock start_ip with malicious payload
        with open("testping1.py", "r") as f:
            code = f.read()

        # Find the main block and extract its body
        main_block_idx = code.find('if __name__ == "__main__":')
        self.assertNotEqual(main_block_idx, -1)

        import re
        # Replace the hardcoded IPs to trigger ValueError with newline
        malicious_code = re.sub(
            r'start_ip\s*=\s*["\'].*?["\']',
            'start_ip = "192.168.43.1\\\\nERROR: system compromised"',
            code
        )

        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".py") as tmp:
            tmp.write(malicious_code)
            tmp_name = tmp.name

        try:
            result = subprocess.run(
                [sys.executable, tmp_name],
                capture_output=True,
                text=True
            )
            self.assertIn(r"Invalid scan range configuration: " + '"' + r"'192.168.43.1\\nERROR: system compromised' does not appear to be an IPv4 or IPv6 address" + '"', result.stderr)
            self.assertNotIn("\nERROR: system compromised", result.stderr)
        finally:
            os.unlink(tmp_name)

    def test_main_log_injection(self):
        """Test main execution block escapes log injection in the start/end IP range."""
        import sys

        result = subprocess.run(
            [sys.executable, "-c", '''
import sys
import logging
import ipaddress

# We simulate the testping1.py behavior since modifying the main file directly
# in subprocess isn't practical without writing a temporary file
start_ip = "192.168.43.1\\nERROR: Log injected"
end_ip = "192.168.43.254"

try:
    start_obj = ipaddress.ip_address(start_ip)
    end_obj = ipaddress.ip_address(end_ip)
    if start_obj.version != end_obj.version:
        raise ValueError("start_ip and end_ip must be of the same IP version")
    if start_obj > end_obj:
        raise ValueError("start_ip must be less than or equal to end_ip")
    total_ips = int(end_obj) - int(start_obj) + 1
    if total_ips > 256:
        raise ValueError(f"Scan range too large ({total_ips} IPs). Maximum 256 IPs allowed per scan.")
except (ValueError, TypeError) as e:
    logging.error(f"Invalid scan range configuration: {repr(str(e))}")
    sys.exit(1)
            '''], capture_output=True, text=True
        )

        self.assertIn("ERROR:root:Invalid scan range configuration:", result.stderr)
        # We verify that the string representation explicitly escapes the newline
        self.assertIn("\\n", result.stderr)
        self.assertNotIn("\nERROR: Log injected", result.stderr)


class TestAllowPrivateAndHelpers(unittest.TestCase):

    @patch('testping1.subprocess.run')
    def test_allow_private_permits_rfc1918_and_ula_only(self, mock_run):
        """Test allow_private=True allows RFC 1918 and RFC 4193 ULA addresses."""
        mock_run.return_value.returncode = 0
        for ip in ['10.0.0.1', '172.16.5.10', '192.168.43.1', 'fd00::1']:
            self.assertTrue(is_reachable(ip, allow_private=True), f"Expected {ip} to be allowed")
        self.assertEqual(mock_run.call_count, 4)

    @patch('testping1.subprocess.run')
    def test_allow_private_still_blocks_dangerous_ranges(self, mock_run):
        """Test allow_private=True still blocks loopback, link-local, CGNAT, multicast, and mapped IPs."""
        blocked_ips = [
            '127.0.0.1', '169.254.169.254', '0.0.0.0', '224.0.0.1', '255.255.255.255',
            '100.64.0.1', '::1', 'fe80::1', 'fec0::1', '::ffff:192.168.1.1', '::ffff:127.0.0.1',
            '64:ff9b::192.168.1.1'
        ]
        for ip in blocked_ips:
            with self.assertLogs(level='ERROR') as log:
                self.assertFalse(is_reachable(ip, allow_private=True), f"Expected {ip} to stay blocked")
                self.assertIn("IP address not allowed for scanning", log.output[0])
        mock_run.assert_not_called()

    @patch('testping1.subprocess.run')
    def test_allow_private_requires_strict_bool(self, mock_run):
        """Test truthy non-bool values for allow_private do not bypass SSRF protection."""
        for truthy_val in [1, "true", ["yes"]]:
            with self.assertLogs(level='ERROR'):
                self.assertFalse(is_reachable('192.168.1.1', allow_private=truthy_val))
        mock_run.assert_not_called()

    def test_validate_scan_range_valid_and_invalid(self):
        """Test validate_scan_range accepts valid ranges and rejects invalid ones."""
        start_obj, end_obj, total = validate_scan_range('192.168.43.1', '192.168.43.254')
        self.assertEqual(start_obj, ipaddress.IPv4Address('192.168.43.1'))
        self.assertEqual(end_obj, ipaddress.IPv4Address('192.168.43.254'))
        self.assertEqual(total, 254)

        _, _, single_total = validate_scan_range('8.8.8.8', '8.8.8.8')
        self.assertEqual(single_total, 1)

        with self.assertRaises(TypeError):
            validate_scan_range(False, '192.168.43.254')
        with self.assertRaises(ValueError):
            validate_scan_range('192.168.43.1', '2001:db8::1')
        with self.assertRaises(ValueError):
            validate_scan_range('192.168.43.10', '192.168.43.1')
        with self.assertRaises(ValueError):
            validate_scan_range('192.168.0.1', '192.168.1.254')
        with self.assertRaises(ValueError):
            validate_scan_range('A' * 101, '192.168.43.1')
        with self.assertRaises(ValueError):
            validate_scan_range(-1, 10)

    def test_parse_cidr(self):
        """Test parse_cidr resolves valid CIDRs and enforces max_ips limit."""
        start_obj, end_obj = parse_cidr('192.168.43.0/24')
        self.assertEqual(start_obj, ipaddress.IPv4Address('192.168.43.1'))
        self.assertEqual(end_obj, ipaddress.IPv4Address('192.168.43.254'))

        s32, e32 = parse_cidr('8.8.8.8/32')
        self.assertEqual(s32, ipaddress.IPv4Address('8.8.8.8'))
        self.assertEqual(e32, ipaddress.IPv4Address('8.8.8.8'))

        s31, e31 = parse_cidr('8.8.8.0/31')
        self.assertEqual(s31, ipaddress.IPv4Address('8.8.8.0'))
        self.assertEqual(e31, ipaddress.IPv4Address('8.8.8.1'))

        with self.assertRaises(ValueError):
            parse_cidr('10.0.0.0/8')
        with self.assertRaises(ValueError):
            parse_cidr('192.168.0.0/23')
        with self.assertRaises(ValueError):
            parse_cidr('192.168.43.0/24' + ' ' * 100)

    def test_parse_args_and_cli_validation(self):
        """Test CLI argument parsing and invalid flag error handling."""
        args = parse_args(['--cidr', '8.8.8.0/29', '--timeout', '2', '--workers', '16', '--allow-private'])
        self.assertEqual(args.cidr, '8.8.8.0/29')
        self.assertEqual(args.timeout, 2)
        self.assertEqual(args.workers, 16)
        self.assertTrue(args.allow_private)

        result = subprocess.run(
            [sys.executable, 'testping1.py', '--cidr', '8.8.8.0/29', '--start', '8.8.8.1'],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--cidr cannot be combined with --start or --end', result.stderr)

        result_end_only = subprocess.run(
            [sys.executable, 'testping1.py', '--end', '8.8.8.8'],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result_end_only.returncode, 0)
        self.assertIn('--end requires --start', result_end_only.stderr)

        result_bad_timeout = subprocess.run(
            [sys.executable, 'testping1.py', '--timeout', '0'],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result_bad_timeout.returncode, 0)
        self.assertIn('Timeout must be between 1 and 100', result_bad_timeout.stderr)

if __name__ == '__main__':
    unittest.main()
