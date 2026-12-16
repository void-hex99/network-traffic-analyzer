# UDP Traffic Analysis

## Objective
Inspect a UDP packet and its header fields in Wireshark.

## Observed Example
- Application protocol: NTP (Network Time Protocol)
- Server port: 123
- Client ephemeral port: 55130
- UDP length: 56 bytes
- UDP payload: 48 bytes
- Checksum: 0xeb41 (Wireshark displayed it as unverified)

## Interpretation
The packet was identified as an NTP response from the server port commonly used by NTP. UDP length includes the 8-byte UDP header and 48-byte payload.

## Conclusion
This exercise demonstrates how to inspect UDP header fields in Wireshark. Checksum status is recorded as displayed by the analyzer and is not claimed to be independently verified.
