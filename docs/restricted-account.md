# Settings for a restricted account (restricted/README.md)

Off by default; set in the user config only.

| setting | default | what it does |
|---|---|---|
| `project: <dir>` | unset | every call uses `<dir>/.bouncer`; no other `.bouncer/` is read |
| `on_abort` | `allow` | `deny`: `bouncer abort` refuses the pending call |
| `on_bad_input` | `allow` | `deny`: an unreadable hook payload is refused |
| `input_chars` | 2000 | how much of a tool's input the classifier sees |

`project`: the folder named holds the rules, not the work, so the judge is
not told it is the project root.
