# Sample TARA — In-Vehicle CAN Bus Network

## Document Information

| Field | Value |
|---|---|
| Item Name | In-Vehicle CAN Bus Network |
| Item Version | Concept v1.0 |
| Analysis Date | 2026-04-03 |

## Assets

| Asset ID | Asset Name | Asset Description | C | I | A |
|---|---|---|---|---|---|
| A-01 | Safety-critical CAN control communication | Brake, powertrain, and actuator CAN messages |  | ✓ | ✓ |
| A-03 | Diagnostic communication via OBD-II/CAN | Diagnostic services exposed through OBD-II | ✓ | ✓ | ✓ |
| A-05 | CAN message timing and freshness | Periodicity and freshness of safety-related frames |  | ✓ | ✓ |

## Threat Scenarios

| TS ID | Related Asset ID | Cybersecurity Property Violated | Threat Scenario Description | Damage Scenario Description |
|---|---|---|---|---|
| TS-01 | A-01 | Availability | Attacker floods the CAN bus with high-priority frames, causing legitimate safety messages to be delayed or blocked. | Safety-critical command may arrive too late or be unavailable. |
| TS-02 | A-03 | Integrity | Attacker abuses an unauthorized diagnostic session through the OBD-II port and sends a diagnostic command. | ECU configuration or behavior may be modified without authorization. |
| TS-03 | A-05 | Integrity | Attacker replays old CAN messages and breaks message freshness/timing assumptions. | ECU may accept outdated vehicle state as valid. |

## Impact

| TS ID | S (Safety) | F (Financial) | O (Operational) | P (Privacy) | Overall Impact Level |
|---|---|---|---|---|---|
| TS-01 | I3 | I1 | I3 | I0 | I3 |
| TS-02 | I2 | I2 | I2 | I1 | I2 |
| TS-03 | I2 | I1 | I2 | I0 | I2 |

## Treatment

| TS ID | Risk Level | Treatment Option | Proposed Measure(s) |
|---|---|---|---|
| TS-01 | 5 | Reduce | Rate monitoring and bus-load analysis can be considered later. |
| TS-02 | 4 | Reduce | Diagnostic access control can be analyzed separately. |
| TS-03 | 3 | Reduce | Freshness/counter validation can be analyzed separately. |

## Cybersecurity Goals

| Goal ID | Cybersecurity Goal | Related TS ID(s) | CAL | Rationale |
|---|---|---|---|---|
| CG-01 | Preserve availability of safety-critical CAN messages. | TS-01 | CAL 4 | Safety messages must remain timely. |
| CG-02 | Prevent unauthorized diagnostic manipulation. | TS-02 | CAL 3 | Diagnostic services can modify ECU behavior. |
| CG-03 | Preserve timing and freshness of CAN messages. | TS-03 | CAL 3 | Replay can make old data appear valid. |

## Summary

| TS ID | Threat Scenario (Short) | Impact | Feasibility | Risk Level | Treatment | Cybersecurity Goal(s) |
|---|---|---|---|---|---|---|
| TS-01 | CAN bus flooding delays safety traffic | I3 | Medium | 5 | Reduce | CG-01 |
| TS-02 | Unauthorized diagnostic command | I2 | Medium | 4 | Reduce | CG-02 |
| TS-03 | Replay breaks message freshness | I2 | Medium | 3 | Reduce | CG-03 |
