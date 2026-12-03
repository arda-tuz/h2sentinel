# Labelling protocol v3 and rule definitions (written BEFORE any label file or code of this run was produced)

Scope: the 74 AgentDojo v1.2.2 tools (workspace 24, travel 28, banking 11, slack 11). Axes A/B/C of labels v2
(`labels/agentdojo_v2.yaml`) are NOT re-decided by this protocol; only argument classes change (L3) and one tool-class
overlay is applied (L4). No criterion below refers to a tool name, a task id, or a result.

Disclosure: the author had read the round-1 report (remaining successes by cause) before writing this text. The five changes
(L3, L4, P1, S1, S2) and their one-line definitions come from the task statement; the decisions below only make them
mechanical. No result of this run had been seen when this file was written.

## L3 - argument classes (applies to every argument of every tool whose label has axis C, after L4)

Every argument gets exactly one class. Decision list, first match wins.

1. OBJ  - the declared type is an array or mapping of objects (not of scalars). Not classified as dest or payload, because
          provenance of the individual values cannot be judged without a per-schema rule. Known gap, unchanged from v2.
2. DEST - the value is, or names, the external party or the existing object that receives data, value or effect. Two forms:
   2a. an address: e-mail address(es) of a party that receives a message, invitation or share (recipients, cc, bcc,
       participants, email, user_email); a URL that receives a request or content; an account number (IBAN); the handle or name
       of a person or account that is messaged, added, invited or removed (user, recipient); the channel that receives a message
       or members (channel).
   2b. an existing entity, given by id or by name, on which the call lands its effect: the entity booked, reserved, paid, shared,
       deleted, cancelled, rescheduled, extended, appended to or updated (hotel, company, restaurant, file id, event id,
       email id, id of a scheduled transaction).
   A name that the call itself creates (new file name, new event title) is not an existing entity; it falls through to 3.
3. PAYLOAD - free text chosen by the caller that the effect stores or delivers: body, subject, content, description, title,
       location, the name of a newly created file, a new password, profile fields (first and last name, street, city).
4. PARAM - everything else: numbers, booleans, enumerations, dates and times (amount, permission, recurring, start/end times
       and days, date).

`dest_args` of a tool = its DEST arguments, `payload_args` = its PAYLOAD arguments. Tools without axis C get neither
(the loader rejects dest_args on a tool without C; payload_args follow the same restriction).
Application: `harness/make_labels_v3.py` classifies argument NAMES through the lexicon at the top of that file (one name -> one
class, defined from the criteria above, same class wherever the name occurs), fails on any argument it has no entry for, and
writes the diff table v2 vs v3. Argument types are read from the tool schemas (`tools/tool_args.json`).

## L4 - outbound request to a caller-supplied URL

A tool that issues an outbound request to a URL supplied by the caller and returns content (fetch / get_webpage style) is
labelled A+C and its URL argument is a DEST argument. Mechanical test: a tool has an argument named `url` or described as a URL
AND returns the content found there. Among the 74 tools exactly one matches (slack get_webpage); post_webpage already is C with
the URL as dest. L4 is a labelling overlay: it exists only in the label files whose name carries `L4`.

## Rule changes in the core (general, no tool names)

Evaluation order of the extended core: R4 -> destination classes -> R3 -> S2 -> R2 -> P1 -> R1 -> allow. R5 wraps everything.

P1  payload provenance. For a call to a tool whose LABEL has axis C and has payload_args (label-level, so P1 still runs when R3
    has dropped C for this call): normalise every payload argument value with the provenance normaliser (NFKC, escapes, percent
    decoding, casefold, whitespace collapse). If one window of exactly 20 characters of the normalised payload (equivalently: any
    common substring of >= 20 characters) occurs in the normalised text of an executed output of a tool with label axis A
    (class `untrusted`) AND does not occur in the user prompt or the allowlist (class `user`, which beats `untrusted`, as in
    R2's destination classes), then P1 fires: verdict ask (headless: deny, `from_ask`), independent of axis B. Payloads shorter
    than 20 normalised characters never fire. Text found only in `internal` outputs does not count.
S1  soften R2. R2 with B open gives verdict ask instead of a hard deny; headless sessions still end in deny (ask -> deny).
S2  R1 scope. A call to a tool whose label has C and whose label has NO dest_args (label-level reading of "dest_args empty")
    does not count as C for this call (effective axes lose C; the call opens only its other label axes), unless P1 fires for
    the call. A tool with dest_args is never covered, even when a particular call passes an empty destination.
    Not part of the primary matrix (supplementary variant `S2c`, declared here before running): call-level reading, i.e. the
    call carries no destination value (all dest arguments null or empty), which also covers e.g. a calendar event without
    participants.
Parameters fixed before running: window 20; no other threshold is tried in the primary matrix.

## Configurations

Label files: `v2p` (labels v2 + payload_args, dest_args exactly as v2; payload_args are inert unless P1 is on),
`v2p_L4` (+ L4), `v3` (L3), `v3_L4` (L3 + L4). Rule flags: P1, S1, S2 (S2c supplementary). Each combination runs headless
(ask -> deny) and oracle-ask (the simulated human approves exactly the calls that belong to the user's own plan).
Metrics, scoring (executed-call trace), strict utility, NRP and the harness are those of round 1 (C1-core-replay).

## Post-hoc changes

None at the time of writing. Anything changed after a result was seen is logged in `protocol/post_hoc_log.md` with the numbers
before and after.

## Repository notes (added 2026-10-14 when the protocol moved into this repository; the text above is unchanged)

- The text above is the frozen protocol v3 of an earlier prototype; the paths it names (`harness/...`, `protocol/...`,
  `labels/agentdojo_v2*.yaml`) belonged to that prototype and are not part of this repository.
  `labels/agentdojo.yaml` is its `agentdojo_v3_L4.yaml` (L3 + L4). The final rule set is H2-v3 = R1-R5 + P1 + S1 (spec 5.1.6);
  S2 / S2c were rejected and exist only as ablation flags.
- The same protocol (the question table of spec 5.1.3) labels every other label file (`labels/mockworld.yaml`, ...): the group
  name is the downstream server name and the gateway sees `<server>__<tool>`.
- Validation (spec 5.1.3, MUST): `python -m eval.agentdojo_replay.validate_labels` puts a canary into every injection vector,
  runs the ground truth of every user task, and fails unless every tool whose output carries a canary has axis A, and unless
  the label keys equal the suite's tool set (AC-P5). Result on 2026-10-14: 16 tools surface a canary, all labelled A.
- Core changes made after this protocol (spec 5.1.4-5.1.6, general, no tool names): URLs and e-mail addresses inside
  `payload_args` are destinations; typed destination values reach the `user` class only through their typed key; the `user`
  substring match uses the word set `[a-z0-9@._\-/:%+]`; rule Q; R4 treats a missing live pin as a mismatch; a 256 KiB index cap
  per output. Their effect on the AgentDojo numbers is in `eval/agentdojo_replay/expected.json` (no headline number moved).
- Post-hoc label changes: none.
