####################################################
# LSrouter.py
# Name:
# HUID:
#####################################################

import json

from packet import Packet
from router import Router


class LSrouter(Router):
    """Link state routing protocol implementation."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self.ports = {}
        self.local_edges = {}
        self.database = {addr: (0, {})}
        self.forwarding = {}

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            outgoing = self.forwarding.get(packet.dst_addr)
            if outgoing is not None:
                self.send(outgoing, packet)
            return

        if not packet.is_routing or port not in self.ports:
            return

        origin, version, edges = json.loads(packet.content)
        old_version, old_edges = self.database.get(origin, (-1, {}))
        if origin == self.addr or version <= old_version:
            return

        self.database[origin] = version, edges
        if edges != old_edges:
            self._find_routes()
        self._flood(packet.content, port)

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.ports[port] = endpoint, cost
        if not self._refresh_local_edges():
            self._send_update(port, self._encode(self.addr))

        for origin in self.database:
            if origin != self.addr:
                self._send_update(port, self._encode(origin))

    def handle_remove_link(self, port):
        """Handle removed link."""
        if self.ports.pop(port, None) is not None:
            self._refresh_local_edges()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._flood(self._encode(self.addr))

    def _refresh_local_edges(self):
        direct = {}
        for port, (endpoint, cost) in self.ports.items():
            candidate = cost, port
            if endpoint not in direct or candidate < direct[endpoint]:
                direct[endpoint] = candidate

        self.local_edges = direct
        version, old_edges = self.database[self.addr]
        edges = {endpoint: cost for endpoint, (cost, _) in direct.items()}
        self._find_routes()
        if edges == old_edges:
            return False

        self.database[self.addr] = version + 1, edges
        self._flood(self._encode(self.addr))
        return True

    def _find_routes(self):
        settled = {self.addr}
        pending = {
            endpoint: (cost, 1, port)
            for endpoint, (cost, port) in self.local_edges.items()
            if endpoint != self.addr
        }
        forwarding = {}

        while pending:
            current = min(pending, key=pending.get)
            cost, hops, port = pending.pop(current)
            settled.add(current)
            forwarding[current] = port
            _, edges = self.database.get(current, (-1, {}))
            for endpoint, link_cost in edges.items():
                if endpoint in settled:
                    continue
                candidate = cost + link_cost, hops + 1, port
                if endpoint not in pending or candidate < pending[endpoint]:
                    pending[endpoint] = candidate

        self.forwarding = forwarding

    def _encode(self, origin):
        version, edges = self.database[origin]
        return json.dumps((origin, version, edges))

    def _flood(self, content, incoming=None):
        for port in self.ports:
            if port != incoming:
                self._send_update(port, content)

    def _send_update(self, port, content):
        neighbor, _ = self.ports[port]
        self.send(port, Packet(Packet.ROUTING, self.addr, neighbor, content))

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return f"LSrouter(addr={self.addr})"
