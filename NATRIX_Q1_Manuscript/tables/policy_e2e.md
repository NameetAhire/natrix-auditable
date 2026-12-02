| step | request | HTTP | policy state |
|-----------------|---------------------------|------------------|--------------------------------------|
| 1 sighting | `/.env` from 198.51.100.20 | 403, recon | observed; votes `rules`+`gate`; trust 2 |
| 2 sighting | `/.env` from 203.0.113.30 | 403, recon | canary starts, trust 3; subnet observed, trust 2 |
| 3 clean | benign routes | 502, no origin | canary 50/50, no hits; promoted, trust 4; votes `gate`+`rules` |
| 4 sighting | `/.env` from 192.0.2.99 | 403, learned | promoted signature active |
| 5 WAF rule | `union select from secrets` | 200, candidate | observed, not enforced |

The audit chain verified 13 of 13 rows. The promoted rule was the only active
learned rule; the subnet candidate and the operator proposal stayed `observed`.
