# PSA-003 Blocker Register

Updated after PSA-003 B-05 handover and documentation closure.

| ID | Item | Status | Evidence / note |
|---|---|---|---|
| PSA3-B02 | Live GitHub App authentication | Closed | Run 46542320992 |
| PSA3-B03 | Active, pending, and non-member membership states | Closed | Runs 46542320992, 46619344228, 46620188749 |
| PSA3-B04-POS | Positive live DNS ownership | Closed | Run 46625665339 |
| PSA3-B04-N1 | Wrong expected challenge | Closed | Run 46626559438 |
| PSA3-B04-N2 | Missing TXT record | Closed | Run 46626608576 |
| PSA3-B04-N3 | Multiple TXT records exact match | Closed | Run 46629945922 |
| PSA3-B04-N4 | Injected resolver failure classification | Closed | Local test suite |
| PSA3-B04-CLEANUP | Remove B-04 test TXT records | Open | Both values intentionally retained for this test sequence |
| PSA3-B04-REMOVAL | Live removed-record rejection | Deferred limitation | Not executed because the records must remain published |
| PSA3-B04-TIMEOUT | Live public-DNS timeout | Deferred limitation | Nondeterministic without controlled resolver/network; injected tests cover classification |
| PSA3-B04-LOOKALIKE | Live look-alike-domain DNS test | Deferred limitation | Unit/security coverage exists; no live look-alike zone was used |
| PSA3-B04-EXPIRY | Challenge expiration | Open limitation | Not supported by the current policy schema or verifier |
| PSA3-B05 | Live fork-PR security validation | Closed | Security validation PASS; report `docs/security/PSA-003-B05-REPORT.md`; runs 46638567444, 46638567602, 46640072828, 46640072831, 46640073142; PR #1 closed |
| PSA3-B05-CLEANUP | Delete disposable fork and B-05 marker resources | Open | Blocked: HTTP 403, missing `delete_repo` scope/admin rights; manual owner action required |
| PSA3-B05-GAP1 | Explicit fork-origin classification | Open | Candidate production improvement; not yet implemented |
| PSA3-B05-GAP2 | Base repository identity validation | Open | Candidate production improvement; not yet implemented |
| PSA3-B05-GAP3 | Current PR head SHA cross-check | Open | Limitation documented; evaluated commits re-read from API |
| PSA3-B05-GAP4 | Explicit full-SHA validation in PR path | Open | Candidate production improvement; not yet implemented |
| PSA3-B05-SC06 | Same-repository control PR | Not tested | Automated regression coverage exists; no live PR opened |
| PSA3-B05-SC07 | Deleted/inaccessible fork | Not tested | Automated 404 regression coverage exists; live deletion blocked |

No release tag exists, and PSA-003 does not claim production readiness. B-06 and B-07 have not been started.