## Security

- Detection rule `table_rule` (Markdown table delimiter row) no longer takes quadratic time on a long row: about 155 s to 6 ms on a 64 KB finditer worst case; fullmatch results unchanged.
- Detection rule `fence_open` no longer takes quadratic time on a long run of spaces: about 46 s to 3 ms at 64 KB; match results unchanged.
- Detection rule `no_host` no longer takes quadratic time on a long scheme-like run: about 6.6 s to 1.3 ms at 64 KB; fullmatch results unchanged.
- Detection rule `refresh` (meta refresh URL) no longer takes quadratic time on a long run of blanks: about 24 s to 2 ms at 64 KB; match and finditer results unchanged.
- MCP rule `conversation_to_argument.en.arg_name` no longer takes quadratic time on a long word: 5.3 s at 16 KB to 5 ms at 64 KB; finditer results unchanged.
