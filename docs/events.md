# harnesswatch event format (JSONL)

For a harness harnesswatch has no adapter for: write one JSON object per line to
`~/.harnesswatch/events/<project>/<session>.jsonl`, or anywhere and pass `--from jsonl --root DIR`.

```json
{"ts":"2026-12-20T09:00:00Z","kind":"prompt","target":"ship it"}
{"ts":1797757201000,"kind":"tool_call","tool":"Bash","target":"git commit -m x","call_id":"a"}
{"ts":1797757202000,"kind":"tool_result","call_id":"a","error":"hook","target":"blocked by hook"}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `ts` | yes | unix milliseconds, or an RFC 3339 string |
| `kind` | yes | `prompt` · `say` · `tool_call` · `tool_result` · `skill` · `subagent` · `hook` · `compact` |
| `session` | no | default: the file name without `.jsonl` |
| `project` | no | default: the folder the file is in |
| `agent` | no | default: `session`; give subagents their own id |
| `parent` | no | the session a subagent belongs to |
| `harness` | no | default: `jsonl` |
| `tool` | no | tool name; use Claude Code's names (`Bash`, `Read`, `Write`, `Edit`, `Grep`, `Glob`, `WebFetch`, `Task`, `Skill`) so the built-in rules apply |
| `target` | no | the command, path, prompt text, skill or subagent name |
| `call_id` | no | joins a `tool_result` to its `tool_call` |
| `error` | no | on a `tool_result` that failed: `denied` (the user or a permission rule refused the call before it ran; a tool's own "access denied" is `other`) · `hook` (a hook blocked it) · `interrupt` · `other` |
| `sig` | no | a short signature of the error text, to group repeats |
| `edit_old`, `edit_new` | no | fingerprints of an edit, to spot the same edit tried again |

Text is redacted on the way in (tokens, keys, `password=`…) and clipped. A line that is not JSON or
lacks `ts`/`kind` is counted as "not parsed" and skipped.
