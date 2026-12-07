# Bounded non-adaptive syntactic transformation sensitivity (CSIC 2010, P1)

| model / slice | n | clean recall | mutated recall | Δ (pp) | clean FPR | evaded |
|---|---:|---:|---:|---:|---:|---:|
| NATRIX (`v3`, all) | 15,953 | 92.60 | 82.47 | -10.13 | 1.93 | 2,639 |
| CRS 4.25.2 PL1 (all) | 15,953 | 26.84 | 26.05 | -0.79 | 0.03 | 126 |
| `v3-D` diagnostic (all) | 15,953 | 95.46 | 85.51 | -9.95 | 2.08 | 2,222 |
| NATRIX: `dilution` | 14,338 | 91.82 | 80.55 | -11.27 | — | 2,639 |
| NATRIX: `double_encode` | 12,602 | 92.13 | 89.27 | -2.86 | — | 1,325 |
| NATRIX: `case` | 621 | 97.91 | 97.26 | -0.64 | — | 16 |
| NATRIX: `sql_comment` | 72 | 100.00 | 100.00 | 0.00 | — | 0 |
| CRS PL1: `sql_comment` | 72 | 61.11 | 0.00 | -61.11 | — | 44 |
