####################################################
# DVrouter.py
# Name:
# HUID:
#####################################################

import json

from packet import Packet
from router import Router


class DVrouter(Router):
    """Distance vector routing protocol implementation."""

    MAX_HOPS = 15

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self.peers = {}
        self.received = {}
        self.table = {}
        self.revision = 0

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            entry = self.table.get(packet.dst_addr)
            if entry is not None:
                self.send(entry[2], packet)
            return

        if not packet.is_routing or port not in self.peers:
            return

        revision, vector = json.loads(packet.content)
        previous_revision, previous_vector = self.received.get(port, (-1, {}))
        if revision <= previous_revision:
            return

        self.received[port] = revision, vector
        if vector != previous_vector and self._recalculate():
            self._send_vectors()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.peers[port] = endpoint, cost
        self.received.pop(port, None)
        self._recalculate()
        self._send_vectors()

    def handle_remove_link(self, port):
        """Handle removed link."""
        self.peers.pop(port, None)
        self.received.pop(port, None)
        if self._recalculate():
            self._send_vectors()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._send_vectors()

    def _recalculate(self):
        table = {}
        for port, (peer, link_cost) in self.peers.items():
            self._consider(table, peer, (link_cost, 1, port))
            _, vector = self.received.get(port, (-1, {}))
            for destination, (cost, hops) in vector.items():
                if hops < self.MAX_HOPS:
                    self._consider(table, destination, (link_cost + cost, hops + 1, port))

        changed = table != self.table
        self.table = table
        return changed

    def _consider(self, table, destination, candidate):
        if destination == self.addr:
            return
        current = table.get(destination)
        if current is None or candidate < current:
            table[destination] = candidate

    def _send_vectors(self):
        self.revision += 1
        for port, (peer, _) in self.peers.items():
            vector = {self.addr: (0, 0)}
            for destination, (cost, hops, next_port) in self.table.items():
                if self.peers[next_port][0] != peer:
                    vector[destination] = cost, hops
            content = json.dumps((self.revision, vector))
            self.send(port, Packet(Packet.ROUTING, self.addr, peer, content))

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return f"DVrouter(addr={self.addr})"
