"""Run with python3 -B -m unittest discover -s tools/local."""
import socket
import unittest
from unittest.mock import patch

import iphone


class WiredPreview(unittest.TestCase):
    def test_only_one_matching_usb_target(self):
        def entry(kind, serial):
            return dict(DeviceID=7, Properties=dict(ConnectionType=kind, SerialNumber=serial))
        usb = entry("USB", "selected")
        cases = [entry("Network", "selected"), entry("USB", "other")]
        with patch.object(iphone, "mux", return_value=dict(DeviceList=cases)):
            with self.assertRaises(ValueError):
                iphone.wired("selected")
            cases.append(usb)
            self.assertEqual(iphone.wired("selected"), 7)
            cases.append(usb)
            with self.assertRaises(ValueError):
                iphone.wired("selected")

    def test_suspension_and_disconnect_never_start_tls(self):
        client, phone = socket.socketpair()
        with client, phone, patch.object(socket, "create_connection") as dial:
            with patch.object(iphone.select, "select", return_value=([], [], [])):
                with self.assertRaises(TimeoutError):
                    iphone.forward(phone, 1)
            client.close()
            with self.assertRaises(EOFError):
                iphone.forward(phone, 1)
            dial.assert_not_called()

    def test_foreground_forwards_first_bytes_and_response(self):
        client, phone = socket.socketpair()
        bridge, server = socket.socketpair()
        with client, phone, bridge, server, patch.object(socket, "create_connection", return_value=bridge) as dial:
            client.sendall(b"request")
            server.sendall(b"reply")
            server.shutdown(socket.SHUT_WR)
            iphone.forward(phone, 1234)
            dial.assert_called_once_with(("127.0.0.1", 1234), timeout=5)
            self.assertEqual(server.recv(32), b"request")
            self.assertEqual(client.recv(32), b"reply")
