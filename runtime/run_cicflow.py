#!/usr/bin/env python3
"""Wrapper chạy cicflowmeter đúng cách"""
import sys
from cicflowmeter.flow_session import FlowSession
from scapy.all import AsyncSniffer

def run(input_file, output_file):
    session = FlowSession(
        output_mode="csv",
        output=output_file,
        fields=None,
        verbose=False,
    )
    s = AsyncSniffer(
        offline=input_file,
        filter="ip and (tcp or udp)",
        prn=session.process,
        store=False,
    )
    s.start()
    s.join()
    print(f"Flows captured: {session.packets_count} packets")
    session.flush_flows()
    print(f"Done -> {output_file}")

if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2])
