# Shipped 22-dimensional request feature contract (v3)

| feature | Ver. | group | Src | Ret. | definition |
|---|---|---|---|---|---|
| `payload_length` | v1 | shape | P,Q,B | no | $\|P\|$, target + body ($\le 8,192$ code pts) |
| `shannon_entropy` | v1 | shape | P,Q,B | no | $-\Sigma_i p_i \log_2 p_i$ over chars in $P$ |
| `special_char_ratio` | v1 | shape | P,Q,B | no | non-ASCII-alnum, non-space / $\|P\|$ |
| `digit_ratio` | v1 | shape | P,Q,B | no | ASCII digits `0-9` / $\|P\|$ |
| `uppercase_ratio` | v1 | shape | P,Q,B | no | ASCII letters `A-Z` / $\|P\|$ |
| `token_count` | v1 | shape | P,Q,B | no | whitespace-split tokens in $P$ |
| `sql_keyword_score` | v1 | signature | P,Q,B | yes | hits among 12 SQL tokens in $D(P)$ |
| `xss_keyword_score` | v1 | signature | P,Q,B | yes | hits among 9 XSS tokens in $D(P)$ |
| `path_traversal_score` | v1 | signature | P,Q,B | yes | hits: 6 traversal tokens in $D(P)$ |
| `user_agent_anomaly` | v1 | signature | UA | yes | flag: 16 scanner tokens in `lower(UA)` |
| `command_injection_score` | v2 | evasion | P,Q,B | yes | hits: 7 shell regex patterns in $D(P)$ |
| `hex_encoding_ratio` | v2 | evasion | P,Q,B | no | `%XX`, `\xXX`, `\uXXXX` chars / $\|P\|$ |
| `null_byte_score` | v2 | evasion | P,Q,B | yes | flag: `%00`, `\x00`, `\0`, or NUL in $P$ |
| `param_pollution_count` | v2 | structural | P,Q,B | no | duplicate `key=` parameter count in $P$ |
| `html_tag_density` | v2 | structural | P,Q,B | no | HTML/XML/SVG tags / `token_count` |
| `request_method_risk` | v2 | behavioral | M | yes | `GET`:0.1, `POST`:0.4, `PUT`:0.6, `TRACE`:1.0 |
| `suspicious_extension_flag` | v3 | lexical | P | no | flag: 17 backup/config suffixes pre-`?` |
| `quote_count` | v3 | lexical | P,Q,B | no | count of `'`, `"`, `%27`, `%22` in `lower(P)` |
| `angle_count` | v3 | lexical | P,Q,B | no | count of `<`, `>`, `%3c`, `%3e` in `lower(P)` |
| `double_escape_count` | v3 | lexical | P,Q,B | no | `%25[0-9a-fA-F]{2}` count in `lower(P)` |
| `max_value_special_ratio` | v3 | lexical | Q,B | no | max special-char ratio (Q/B values) |
| `max_value_length` | v3 | lexical | Q,B | no | max decoded value length (Q/B pairs) |
