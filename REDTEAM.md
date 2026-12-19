# Analysis run notes

The original review covered SMCRoute 3.0.0-dev at `25c8d7e` on x86_64
Linux. The daemon accepts administrative commands through a local
mode-0660 socket. The IGMP, MLD and multicast router discovery receive
paths also process network traffic.

## Recorded results

| Harness | Reported observations in the ten-minute runs |
|---------|------------------------------------------------|
| Packet | 694,242 executions, no failures observed |
| IPC | 541,988 executions, no failures observed |
| Netlink | 1,056,988 executions, no failures observed |
| Config | 98 saved crash or timeout inputs, grouped into three findings |

The follow-up config run reported 233,703 executions without a crash or
timeout. These counts describe the inputs exercised in those runs. The
packet harness substitutes a receive function and therefore gives no
evidence about BSD socket return lengths.

The daemon fixes address local configuration and control commands. The
batch fix affects the client. Dropping incomplete datagrams is a separate
receive-path precaution. See the [findings and fixes](doc/analysis-findings.md)
for the operator impact and the regression checks.
