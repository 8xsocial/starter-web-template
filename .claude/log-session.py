#!/usr/bin/env python3
"""
log-session.py — write a markdown log of a Claude Code, Codex or Cursor session into .claude-logs/

CLAUDE.md says the transcript for the session that produced a change belongs on
the branch that ships it. This is what actually writes it.

Two ways to run:
  1. As a hook on UserPromptSubmit, Stop and SessionEnd, so the log is current
     after every prompt and every reply. Claude Code (or Codex) pipes JSON on
     stdin carrying transcript_path, cwd and session_id. Wired up in
     .claude/settings.json, for Codex in .codex/hooks.json (Codex runs it once
     each person trusts the hooks with /hooks), and for Cursor in
     .cursor/hooks.json (see the Cursor section). Every agent's log goes to
     .claude-logs/, its frontmatter naming the agent. The same file is in every
     8x repo: change it in all of them or none.
  2. To backfill sessions that were never logged:
         python3 .claude/log-session.py --backfill
         python3 .claude/log-session.py --backfill --dry-run    # decide nothing, just report
         python3 .claude/log-session.py --backfill --force      # regenerate existing logs
         python3 .claude/log-session.py --backfill --min 5      # loosen the ownership threshold
         python3 .claude/log-session.py --backfill --push       # only this checkout and branch (what pre-push runs)

A log keeps the prompts, everything the agent said, and one line per tool call
naming the tool and its target (a command's first line, a file path, a pattern,
a URL), each in order with its time. Tool output, file contents and any other
tool input are dropped. A log is a record of what was asked, what was done and
what was said back, not a packet capture, and the transcripts are tens of
megabytes precisely because of the traffic this discards. A log past 4 MiB is
written in parts (see LOG_BUDGET), and a part once full is never written again.

Three things here differ from the loggers 8x repos used before this one, each
because it was wrong there in a way that produced no logs at all rather than bad
ones:

  * OUTPUT ROOT. The old version writes to the `cwd` the hook hands it. That
    is the directory Claude Code was launched from, which is not the repo when
    you start the CLI above it: it would write ~/Documents/.claude-logs and the
    repo would stay empty forever. Resolved from CLAUDE_PROJECT_DIR, then by
    walking up to the git root.

  * TRANSCRIPT DISCOVERY. Claude Code keys its transcript directory on the launch
    directory too, so sessions that worked in this repo but were started from
    above it live under ~/.claude/projects/-Users-<you>-Documents, not under this
    repo's own encoded name. The old version looks only at the latter, finds
    an empty directory, and reports success having written nothing. See
    candidate_transcripts.

  * REDACTION. The old pattern list has no entry for a bare high-entropy
    string, so it would not have caught this repo's own database passwords: the
    standard generates 32 bytes of hex and hands them over once. A log is
    committed and pushed, so the bar here is src/server/db-access/redact.ts plus
    every rule any 8x session logger had, and the checkout's own secret values
    (see redact).
"""

import sys, os, re, json, glob, hashlib, subprocess, uuid, difflib
from datetime import datetime, timedelta, timezone

LONG_WORDS = 100  # a prompt longer than this counts as "long content"

# How many times a transcript must reference this repo's path before the session
# is treated as belonging to it. Sessions started from a parent directory are
# shared with every other project worked on from there, and a log is committed,
# so a passing mention of this repo inside a session about another one must not
# drag that other project's conversation into this repo's history. Deliberately
# conservative: a missed session can be backfilled later with --min, a leaked one
# is in the git history.
MIN_MENTIONS = 10


# ----------------------------- helpers -----------------------------

def parse_ts(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None

def to_local(dt):
    return dt.astimezone() if dt else None

def text_from_content(content):
    """Return concatenated text of a message, or None if it carries no real text
    (e.g. a pure tool_result / tool_use payload)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts, has_tool_result, has_image = [], False, False
        for it in content:
            if isinstance(it, dict):
                t = it.get("type")
                if t == "text":
                    parts.append(it.get("text", ""))
                elif t == "tool_result":
                    has_tool_result = True
                elif t == "image":
                    has_image = True
        if parts:
            return "\n".join(parts)
        if has_tool_result:
            return None
        if has_image:  # Claude Code adds "[Image #1]" text itself; this is for a message with none
            return "[image]"
    return None

def is_real_prompt(o):
    if o.get("isSidechain") or o.get("type") != "user":
        return False
    if o.get("isMeta") or o.get("isCompactSummary"):
        return False  # text the harness put in the user's turn
    m = o.get("message")
    if not isinstance(m, dict):
        return False
    c = m.get("content")
    if isinstance(c, list):
        types = [it.get("type") for it in c if isinstance(it, dict)]
        if "tool_result" in types or not {"text", "image"} & set(types):
            return False
    if o.get("origin") is not None and not typed_by_person(o):
        return False  # a finished background task's notice: sent by the harness, not the person
    txt = text_from_content(c)
    return bool(txt and txt.strip())


def author_for(cwd):
    """Resolve the log author: env override -> git user.name -> 'unknown'."""
    env = os.environ.get("CLAUDE_LOG_AUTHOR")
    if env and env.strip():
        return env.strip().replace(" ", "-")
    try:
        out = subprocess.run(
            ["git", "config", "user.name"],
            cwd=cwd, capture_output=True, text=True, timeout=3,
        )
        name = (out.stdout or "").strip()
        if name:
            return name.replace(" ", "-")
    except Exception:
        pass
    return "unknown"


# ----------------------------- sanitize -----------------------------

# Logs are committed and pushed, so redact() blanks everything any 8x session logger
# ever blanked: the union of every old logger's rules (both orgs, 2026-12-10), the
# stricter one where two overlap, plus src/server/db-access/redact.ts. A garbled
# line is a nuisance, a committed credential is an incident. Each old rule is kept at
# its literal floor (its shortest length and plainest characters), even where that
# also blanks ordinary prose; a guard keeps only what no old rule matched.
#
# Each rule is (trigger, pattern, replacement) and runs only on a text holding its
# trigger (a lowercase trigger is matched case-insensitively, a tuple means any of
# them). Most texts are one short tool line, so most rules never run on most texts,
# which keeps a hook on a 25 MB session as fast as before.
MASK = "[REDACTED]"
EMAIL_MASK = "[email-redacted]"
SQL_OMITTED = "[code omitted]"

def _rule(trigger, pattern, repl=MASK, flags=0):
    return ((trigger,) if isinstance(trigger, str) else trigger, re.compile(pattern, flags), repl)

# Credentials by shape, masked whole. Sources in brackets.
SHAPE_RULES = [
    # A PEM private key, through its END line, or to the end of the text when it was
    # cut off [reddit, twitter, kaleidly-v2, yap, peptide, mate, csp, check-secrets].
    _rule("PRIVATE KEY", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:(?!-----BEGIN )[\s\S])*?"
                         r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)"),
    _rule("hooks.slack.com", r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]+"),
    _rule("join.slack.com", r"https://join\.slack\.com/\S*shared_invite/\S+", flags=re.I),
    # Secret-sharing links [kaleidly-v2].
    _rule(("onetimesecret", "1password", "privatebin", "pwpush"),
          r"(https?://[\w.-]*(?:onetimesecret\.com/(?:secret|private)/|share\.1password\.com/s#|privatebin\.\w+/\?|pwpush\.com/p/))"
          r"[^\s)\[\]>\"'`]+", r"\1" + MASK),
    _rule("xox", r"\bxox[abeoprs][-_][A-Za-z0-9_-]{8,}"),
    _rule("xapp-", r"\bxapp-[A-Za-z0-9-]{10,}"),
    # Stripe and RevenueCat secret keys, with or without live_/test_ [peptide, xplays, campaigns].
    _rule("k_", r"\b[srp]k_(?:live|test)_[A-Za-z0-9_-]{8,}|\b[srp]k_[A-Za-z0-9]{16,}"),
    # Every sk- key: OpenAI legacy, proj-, admin- and svcacct-, Anthropic, OpenRouter, from 8
    # characters [a trial repo], and from 20 inside a word, as in desk-booking-calendar-view
    # [reddit, twitter, truth-or-dare]; sk-or wherever it is [another trial repo].
    _rule("sk-", r"sk-or[^\s\"`]*|\bsk-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{20,}"),
    _rule(("pk-", "rk-"), r"\b[pr]k-[A-Za-z0-9]{16,}"),
    _rule("whsec_", r"\bwhsec_[A-Za-z0-9+/=_-]{8,}"),
    _rule(("gh", "github_pat_"), r"\bgh[pousr]_[A-Za-z0-9_-]{8,}|\bgithub_pat_[A-Za-z0-9_-]{8,}"),  # 8 [kaleidly]
    _rule("AIza", r"\bAIza[0-9A-Za-z_-]{8,}"),
    _rule("ya29.", r"\bya29\.[0-9A-Za-z._-]{20,}"),
    _rule("1//0", r"\b1//0[A-Za-z0-9_-]{30,}"),
    _rule("GOCSPX-", r"\bGOCSPX-[A-Za-z0-9_-]{10,}"),
    _rule(("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA"),
          r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{12,}"),
    _rule("eyJ", r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),  # a JWT
    _rule("ey", r"\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # [steadi]
    _rule("postgres", r"\bpostgres(?:ql)?://\S+"),
    _rule("://", r"\b(?:mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^\s\"'`]+"),  # [hiring]
    _rule("Bearer", r"\bBearer\s+[A-Za-z0-9_.~+/=-]{16,}"),
    _rule("sb", r"sb_secret[_-][A-Za-z0-9_-]+|\bsb(?:p|_publishable)[_-][A-Za-z0-9_-]{8,}"),  # sb_secret_ from 1 [a trial repo]
    _rule("vercel_", r"\bvercel_[A-Za-z0-9_]{20,}"),
    _rule("api.vercel.com", r"api\.vercel\.com/v1/integrations/deploy/[A-Za-z0-9_]+/[A-Za-z0-9_-]+"),
    # A Postgres password verifier (pg_authid.rolpassword): SCRAM, and the md5 form.
    _rule("SCRAM", r"SCRAM-SHA-256\$\d+:[A-Za-z0-9+/=$:]*"),
    _rule("md5", r"\bmd5[0-9a-f]{32}\b"),
    _rule("re_", r"\bre_[A-Za-z0-9_-]{8,}|re_[A-Za-z0-9]{20,}"),  # Resend from 8 [kaleidly], inside a word from 20 [reddit]
    _rule("sntry", r"\bsntry[su]_[A-Za-z0-9+/=_.-]{12,}"),
    _rule("ph", r"\bph[acrsx]_[A-Za-z0-9_-]{8,}"),  # PostHog, from 8 [kaleidly]
    _rule(("appl_", "goog_", "amzn_", "strp_"), r"\b(?:appl|goog|amzn|strp)_[A-Za-z0-9]{16,}"),  # RevenueCat
    _rule("8xs_", r"\b8xs_[A-Za-z0-9_-]{8,}"),  # 8xSend
    _rule("tr_", r"\btr_(?:dev|prod|preview)_[A-Za-z0-9_-]{8,}"),  # Trigger.dev
    _rule("pulse_", r"\bpulse_[A-Za-z0-9]{16,}"),
    _rule("npm_", r"\bnpm_[A-Za-z0-9]{36}\b"),
    _rule("expo", r"\bexpo_[A-Za-z0-9]{30,}|(?<=expo\.dev/artifacts/eas/)[A-Za-z0-9_-]{20,}"),
    _rule("pa-", r"\bpa-[A-Za-z0-9_-]{20,}"),  # Voyage
    _rule("xai-", r"\bxai-[A-Za-z0-9_-]{12,}"),
    _rule("EAA", r"\bEAA[A-Za-z0-9]{40,}"),  # Meta
    _rule("SG.", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),  # SendGrid
    _rule("jsn", r"\b[0-9a-z]{20,64}jsn[0-9a-f]{8,}\b"),  # RapidAPI
    _rule("fm", r"\bfm[12]_[A-Za-z0-9+/=_-]{20,}"),  # Fly
    _rule("dcap_", r"dcap_[A-Za-z0-9_-]{43,}"),  # an Orca dispatch capability [sales]
    _rule("ops_", r"\bops_[0-9a-f]{32,}"),  # [campaigns]
    # 8x's own MCP and support tokens [gmeet, linkedin, sales, check-secrets].
    _rule(("8x", "cfm_"), r"\b8xmcp_[A-Za-z0-9_-]{10,}|\b(?:cfm|8xbrand)_[A-Za-z0-9_-]{20,}|\b8x[tu]_[A-Za-z0-9_-]{43}"
                          r"|\b8xads_mc[parcs]_[A-Za-z0-9_-]{43}"),
    # Discord bot token (account id, timestamp and HMAC): no prefix, so no trigger.
    _rule((), r"(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}(?![A-Za-z0-9_-])"),
]

# After an env-style NAME, every value of 6+ characters goes, whatever it is: a word, a number,
# a reference ($STRIPE_SECRET, process.env.X) or a placeholder [mate, yap, peptide, kaleidly,
# truth-or-dare, signals]; under 6, a number or a reference stays (ACCESS_TOKEN_TTL=3600, TOKEN=$X,
# `**NAME:**`). In any case, the same from 6 after a name ending in key, token, secret, password,
# pwd, credential or passphrase [a trial repo]. After any other name a plain word or number stays
# under 8 characters ("max_tokens: 150000"), and from 8 when nothing marks it as a value: no digit,
# no capital inside, under 20 characters, and no token, secret or API, access, private, ingest or
# manage key or service role in the name ("Bypass: Handling") [peptide, v6.1, db-access]. No old
# rule blanked those. After a password's name nothing stays.
PAIR_FLOOR = 6
REFERENCE_RE = re.compile(r"[\[$<{%|\\]|[^A-Za-z0-9]*$")
NUMBER_RE = re.compile(r"\d+(?:[-:,./]\d+)*")
PLAIN_WORD_RE = re.compile(r"[A-Za-z][a-z]*(?:-[a-z]+)*|\d+(?:[-:,./]\d+)*")
PASSWORD_NAME_RE = re.compile(r"passw(?:or)?d|pwd|passphrase|bypass[_-]?code", re.I)  # a bypass code is digits [yap]
END_NAME_RE = re.compile(r"(?:key|token|secret|pwd|credentials?)[\s'\"`\\\]:=>]*$", re.I)
VALUE_NAME_RE = re.compile(r"token|secret|(?:api|access|private|ingest|manage)[_-]?key|service[_-]?role", re.I)

def _pair(m, words=False):
    name, value = m.group(1), m.group(2).rstrip("\\")  # the escape before a JSON-in-JSON closing quote
    if PASSWORD_NAME_RE.search(name):
        return m.group(1) + MASK
    if len(value) < PAIR_FLOOR and (REFERENCE_RE.match(value) or NUMBER_RE.fullmatch(value)):
        return m.group(0)
    plain = words and PLAIN_WORD_RE.fullmatch(value) and not END_NAME_RE.search(name) and (len(value) < 8 or not (
        VALUE_NAME_RE.search(name) or len(value) >= 20 or any(c.isdigit() for c in value) or any(c.isupper() for c in value[1:])))
    return m.group(0) if plain else m.group(1) + MASK

# A credential-named key and its value, however the pair is written: KEY=value,
# "KEY": "value", key: value, key => value, [key]: value, inside JSON held in a JSON string (a
# backslash before every quote; a backslash before anything else is the value's: `\n`,
# a grep's `\|`). Bounded name runs, so a long run costs linear time.
_PAIR_TAIL = r"(?:\\*['\"`]){0,8}\]?\s*(?:=>|[:=])\s*(?:\\*['\"`]){0,8})(?![\\'\"`]*\[(?:REDACTED|redacted)\])([^\s'\"`,;)}\]]{%s,})"
ENV_NAME = (r"[A-Z0-9_]{0,60}(?:KEY|SECRET|TOKEN|PASS|PWD|CREDENTIAL|AUTHORIZATION|DSN|DATABASE_URL|DB_URL|DIRECT_URL"
            r"|CONNECTION_STRING|WEBHOOK|SERVICE_ROLE)[A-Z0-9_]{0,30}")
CONTEXT_RULES = [
    # A .pgpass line, host:port:database:user:password: what the credential handover
    # screen tells an operator to send. The second is any host [check-secrets].
    _rule(":", r"[\w.-]{1,253}\.(?:com|net|org|io|co):\d{2,5}:[\w-]+:[\w.-]+:\S+"),
    _rule(":", r"((?<![\w.*-])[\w.*-]+:(?:\d{2,5}|\*):[\w.*-]+:[\w.*-]+:)(?:\\:|[^:\s]){8,}(?=\s|$)", r"\1" + MASK),
    # A password literal in SQL. Non-greedy, so two in a batch are each masked.
    _rule("password", r"(\bpassword\s+)(['\"])[^'\"]*\2", r"\1\2" + MASK + r"\2", re.I),
    # scheme://user:password@host, the password to the last @ before the path [a trial repo].
    _rule("://", r"(://[^\s:/@]*:)(?:[^\s/]+|[^\s@]+)(@)", r"\1" + MASK + r"\2"),
    # scheme://<token>@host, a token as the user [check-secrets].
    _rule("://", r"(://)[^\s/:@]{16,}(@)", r"\1" + MASK + r"\2"),
    # Authorization: Bot <x> and the other schemes, and the scheme alone: Bearer or Basic and
    # 8+ characters [a trial repo, creatorlab, peptide, csp], Bot or Token and 16+ [check-secrets].
    _rule("authorization", r"(\bAuthorization['\"`]?\s*[:=]\s*['\"`]?(?:Bot|Token|Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}",
          r"\1" + MASK, re.I),
    _rule(("bearer", "basic"), r"(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}",
          r"\1" + MASK, re.I),
    _rule(("bot", "token"), r"(\b(?:bot|token)\s+)[A-Za-z0-9._~+/=-]{16,}",
          r"\1" + MASK, re.I),
    _rule("--pass", r"(?<![\w-])(--pass(?:word|wd)?[=\s]\s*['\"`]?)[^\s'\"`]{6,}", r"\1" + MASK),
    # A password handed over in prose: "pass hunter2two", "the password is hunter24". A
    # digit in it keeps "pass through" readable, as in every old rule [gmeet, linkedin, reddit, mate].
    _rule(("pass", "pwd"), r"\b(pass(?:word|phrase)?|pwd)(\s+)(?=\S*\d)\S{8,}", r"\1\2" + MASK, re.I),
    _rule(("pass", "pwd"), r"\b(password|passwd|pwd)(\s*(?:is|=|:)\s*)(?![\[<{(])(?=[^\s,;]*\d)[^\s,;]{4,}", r"\1\2" + MASK, re.I),
    _rule("seed:user", r"(seed:user\s+\S+\s+)(['\"]?)[^\s'\"]{6,}\2", r"\1\2" + MASK + r"\2"),  # [signals]
    _rule("password", r"((?:\bmachine\s+\S+|^\s*default)(?:\s+(?:login|account|port)\s+\S+)*\s+password\s+|^\s*password\s+)[^\s'\"`]{8,}",
          r"\1" + MASK, re.I | re.M),  # .netrc
    # A credential in a query string, any value [csp, superintelligence, kaleidly-v2,
    # campaigns, check-secrets].
    _rule(("?", "&"), r"([?&][\w.-]{0,64}(?:key|token|secret|password|passwd|pwd|auth|credential|signature|sig|otp|magic|dev"
                      r"|session|bearer|code)[\w.-]{0,64}=)[^&\s\"'`)\[\]#]+", r"\1" + MASK, re.I),
    # A quoted value with a space in it, where the pairs below stop: "password": "two
    # words" [mate, signals].
    _rule(("secret", "token", "pass", "pwd", "key"),
          r"((?:secret|token|passw(?:or)?d|pwd|passphrase|api[_-]?key|private[_-]?key|access[_-]?key)[\w-]*['\"]?\s*[:=]\s*)"
          r"(['\"])(?!\[REDACTED)(?=[^'\"\n]*\s)[^'\"\n]{6,}?\2", r"\1\2" + MASK + r"\2", re.I),
    _rule('"auth', r"(\"_?auth\"\s*:\s*\")[A-Za-z0-9+/=]{8,}(\")", r"\1" + MASK + r"\2"),  # docker config
    _rule('"kty"', r"(\"kty\"[^\n]{0,400}?\"[dk]\"\s*:\s*\")[A-Za-z0-9_-]{20,}|(\"[dk]\"\s*:\s*\")[A-Za-z0-9_-]{20,}(?=\"[^\n]{0,400}?\"kty\")",
          lambda m: (m.group(1) or m.group(2)) + MASK),  # a private JWK
    _rule("cookie", r"(\b(?:set-)?cookie:\s*(?:[\w.-]+=[\"']?[^\s;,'\"`]*[\"']?;\s*)*[\w.-]+=[\"']?)[^\s;'\"`]{16,}",
          r"\1" + MASK, re.I),
    # Any value, from 1 character, after a name ending in one of these [a trial repo] (matched
    # from the word itself: what comes before it in the name changes nothing); from 4
    # after one of campaigns' named variables, YOUTUBE_CLIENT_ID among them [campaigns].
    _rule(("pass", "pwd", "secret", "key", "token"),
          r"((?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key)[\"']?\s*[:=]\s*)"
          r"([\"'])(?!\[REDACTED\]\2)[^\r\n]*?\2", r"\1\2" + MASK + r"\2", re.I),
    _rule(("pass", "pwd", "secret", "key", "token"),
          r"((?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key)\s*(?:=>|[:=](?!>))\s*)"
          r"(?![\"'\s]|\[REDACTED\])[^\s,;`]+", r"\1" + MASK, re.I),
    _rule(("SUPABASE_", "RAPIDAPI_", "YOUTUBE_", "TOKEN_ENCRYPTION_KEY", "CRON_SECRET", "PLAYS_API_KEY", "TIKTOK_"),
          # Grouped so no legacy Supabase key name appears whole: repos whose check-standards
          # bans those names in tracked code would otherwise fail on this file.
          r"(\b(?:SUPABASE_(?:SECRET_KEY|SERVICE_ROLE_KEY|JWT_SECRET)|NEXT_PUBLIC_SUPABASE_(?:PUBLISHABLE|ANON)_KEY"
          r"|RAPIDAPI_KEY|RAPIDAPI_FALLBACK_KEY|YOUTUBE_API_KEY|TOKEN_ENCRYPTION_KEY|CRON_SECRET"
          r"|PLAYS_API_KEY|YOUTUBE_CLIENT_ID|YOUTUBE_CLIENT_SECRET|TIKTOK_CLIENT_KEY|TIKTOK_CLIENT_SECRET)\s*[=:]\s*([\"']?))"
          r"(?!\[REDACTED\])[^\s\"',`]{4,}", r"\1" + MASK),
    # NAME=value with an env-style name [gmeet, linkedin, yap, mate, kaleidly, csp, campaigns,
    # hiring, truth-or-dare, sayso, everyreply, a trial repo].
    _rule(("KEY", "SECRET", "TOKEN", "PASS", "PWD", "CREDENTIAL", "AUTHORIZATION", "DSN", "_URL", "CONNECTION_STRING",
           "WEBHOOK", "SERVICE_ROLE"),
          r"(?<![\w.-])((?:export\s+)?" + ENV_NAME + _PAIR_TAIL % 1, _pair),
    # The same in any case, as code and prose write it [db-access, peptide, reddit,
    # kaleidly-v2, check-secrets, four trial repos].
    _rule(("pass", "pwd", "token", "secret", "key", "credential", "authorization", "dsn", "role", "_url", "-url", "string"),
          r"(?<![\w.-])([\w.-]{0,60}?(?:pass(?:word|wd|phrase)?|pwd|token|secret|key|credentials?|authorization|dsn|service[_-]?role"
          r"|(?:database|db|direct|webhook)[_-]?url|connection[_-]?string)[\w.-]{0,30}"
          + _PAIR_TAIL % PAIR_FLOOR, lambda m: _pair(m, True), re.I),
    # The same, with a TypeScript type, a `]` or ??= ||= &&= before a value of 20+ [check-secrets].
    _rule(("pass", "pwd", "token", "secret", "key", "credential", "authorization"),
          r"((?:pass(?:word|wd|phrase)?|pwd|token|secret|key|credentials?|authorization)[\w.-]{0,30}"
          r"['\"`]?(?:\]\s*:|(?::[^=\n]{0,160})?\s*(?:\|\||&&|\?\?)?=(?![=>]))\s*['\"`]?)(?!\[REDACTED)([^\s'\"`,;)}\]]{20,})", _pair, re.I),
    # A long hex run: 32 is the database access standard's floor for a generated password.
    # It takes 40-character git SHAs too, the right way round.
    _rule((), r"\b[0-9a-f]{32,}\b", flags=re.I),
    # A 32+ character hex or base64 run within a few words of key/token/secret/password [peptide].
    _rule(("key", "token", "secret", "password"),
          r"(\b(?:key|token|secret|password)s?\b[^\n]{0,40}?)(?<![A-Za-z0-9+/_.-])"
          r"(?:[A-Fa-f0-9]{32,}|(?=[A-Za-z0-9+_-]*\d)(?=[A-Za-z0-9+_-]*[A-Za-z])[A-Za-z0-9+_-]{32,}={0,2})(?![A-Za-z0-9+/_.-])",
          r"\1" + MASK, re.I),
    # An international phone number [hiring].
    _rule("+", r"(?<![\w+@/=.-])\+[1-9][\d .()-]{6,22}\d(?![\w.@/-]*\w)", "[phone-redacted]"),
    # Every email address, and a cut-off one ("wrote to somebody@", HEAD@{1}) [reddit, gmeet,
    # linkedin]. The * takes the ***@domain an older version left. Bounded runs, so a long
    # dashed run costs linear time.
    _rule("@", r"[A-Za-z0-9._%+*-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b", EMAIL_MASK),
    _rule("@", r"\b[A-Za-z0-9._%+-]{4,64}@(?![A-Za-z0-9\[])", EMAIL_MASK + "@"),
]
RULES = SHAPE_RULES + CONTEXT_RULES

BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{1000,}={0,2}")  # an inlined file or keystore [check-secrets]
# Two retired reviewer codes that leaked before any redaction, kept as sha256 [yap].
LEAKED_SHA256 = {"3a4486242ca37acfa52a6cd6dd5b2ca5d322f6bc389612940184e87f2e968301",
                 "9ca27f1344eae8375b6ae5492367acbb2ff134a281275bf92762df655fbfc153"}
DIGITS_RE = re.compile(r"(?<!\w)(?<!\d\.)\d{6,12}(?!\w)(?!\.\d)")

# Code that reads like a database statement is omitted: a query and its output carry
# row data and table internals [reddit]. A fenced block that holds one goes whole;
# outside a fence, the line goes. These are reddit's own tests, so prose that holds the
# words goes too: "select the best option from these", "insert into the list".
SQL_WORDS = ("select", "insert", "delete", "update", "create", "alter", "drop", "truncate", "begin", "commit", "rollback",
             "with", "grant", "revoke", "vacuum", "analyze", "explain", "sql")
SQL_START_RE = re.compile(r"^\s*(?:[>$#*-]\s*)*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|BEGIN|COMMIT|ROLLBACK|WITH"
                          r"|TRUNCATE|GRANT|REVOKE|VACUUM|ANALYZE|EXPLAIN)\b")
SQL_STATEMENT_RE = re.compile(
    r"\bselect\b[\s\S]{0,400}?\bfrom\s+[\"`\w.]+|\binsert\s+into\b|\bdelete\s+from\b|\bupdate\s+[\"`\w.]+\s+set\b"
    r"|\b(?:create|alter|drop)\s+(?:or\s+replace\s+)?(?:unique\s+)?(?:table|index|view|schema|database|policy|function"
    r"|trigger|extension|role|type|sequence|materialized)\b|\btruncate\s+(?:table\b|[\"`\w.]+\s*(?:;|$|cascade\b|restart\b))"
    r"|\b(?:begin|commit|rollback)\s*;"
    r"|^\s*with\s+\w+\s+as\s*\(", re.I | re.M)
SQL_HINT_RE = re.compile(SQL_START_RE.pattern.replace("^", "(?m:^)", 1) + r"|(?m:^)\s*(?:`{3,}|~{3,})\s*(?i:sql|psql|pgsql|postgresql|plpgsql)\b")
FENCE_RE = re.compile(r"\s*(`{3,}|~{3,})\s*([\w+-]*)")
SQL_LANGS = {"sql", "psql", "pgsql", "postgresql", "plpgsql"}

def _sql(t):
    return bool(SQL_START_RE.match(t) or SQL_STATEMENT_RE.search(t))

def omit_sql(text):
    if not (SQL_HINT_RE.search(text) or SQL_STATEMENT_RE.search(text)):
        return text
    out, lines, i = [], text.split("\n"), 0
    while i < len(lines):
        f = FENCE_RE.match(lines[i])
        if f:
            j = i + 1
            while j < len(lines) and not lines[j].lstrip().startswith(f.group(1)):
                j += 1
            body = "\n".join(lines[i + 1:j])
            out += [SQL_OMITTED] if f.group(2).lower() in SQL_LANGS or _sql(body) else lines[i:j + 1]
            i = j + 1
            continue
        out.append(SQL_OMITTED if _sql(lines[i]) else lines[i])
        i += 1
    return "\n".join(l for k, l in enumerate(out) if not (l == SQL_OMITTED and k and out[k - 1] == SQL_OMITTED))

# This checkout's own secrets: every value in the repo's .env files (an example file's
# excepted) and every password in ~/.pgpass, blanked wherever it appears whatever its
# shape [signals, a trial repo], and the rest of a line that starts with any name those
# files set, PORT too [a trial repo]. In memory only, never in the cache or a log. Only a
# value under 6 characters stays, as in the old loggers that did this: a word, a number
# or a URL goes like any other.
LOCAL = {"root": None, "values": (), "names": None, "home": None}
LOCAL_FLOOR = 6
ENV_FILE_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*?)\s*$")

def _env_value(raw):
    if len(raw) > 1 and raw[0] in "'\"" and raw.endswith(raw[0]):
        return raw[1:-1]
    return re.split(r"\s+#", raw, 1)[0]

def env_files(root, depth=2):
    """The .env files in root and in the folders up to depth below it (apps/web/.env.local)."""
    try:
        found = list(os.scandir(root))
    except OSError:
        return []
    out = [e.path for e in found if e.name.startswith(".env") and e.is_file()]
    for e in found if depth else ():
        if e.is_dir(follow_symlinks=False) and not e.name.startswith(".") and e.name != "node_modules":
            out += env_files(e.path, depth - 1)
    return out

def use_local_secrets(root):
    if LOCAL["root"] == root:
        return
    names, values = set(), set()
    for path in env_files(root):
        example = re.search(r"\.(?:example|sample|template|dist)$", path)
        try:
            with open(path, errors="replace") as fh:
                for line in fh:
                    m = ENV_FILE_LINE_RE.match(line)
                    if m:
                        names.add(m.group(1))
                        values.add("" if example else _env_value(m.group(2)))
        except OSError:
            continue
    try:
        with open(os.path.expanduser("~/.pgpass"), errors="replace") as fh:
            for line in fh:
                fields = re.split(r"(?<!\\):", line.strip())
                if len(fields) >= 5 and not line.lstrip().startswith("#"):
                    values.add(":".join(fields[4:]).replace("\\:", ":").replace("\\\\", "\\"))
    except OSError:
        pass
    LOCAL["values"] = sorted((v for v in values if len(v) >= LOCAL_FLOOR), key=len, reverse=True)
    names = sorted(names, key=len, reverse=True)
    LOCAL["names"] = re.compile(r"(?m)^(\s*(?:export\s+)?(?:" + "|".join(map(re.escape, names))
                                + r")\b\s*[=:]?\s*)(?!\[REDACTED)\S.*$") if names else None
    # The home folder wherever it appears, inside a longer name too, as the old rule had it.
    LOCAL.update(root=root, home=os.path.expanduser("~").rstrip("/\\") or None)

def redact(text):
    if not text:
        return text
    for v in LOCAL["values"]:
        if v in text:
            text = text.replace(v, MASK)
    if LOCAL["home"]:
        text = text.replace(LOCAL["home"], "~")  # [reddit, twitter]
    if LOCAL["names"]:
        text = LOCAL["names"].sub(r"\1" + MASK, text)
    if len(text) >= 1000:
        text = BASE64_RE.sub(MASK, text)
    low = text.lower()
    for trigger, rx, repl in RULES:
        if not trigger or any(t in (low if t.islower() else text) for t in trigger):
            text = rx.sub(repl, text)
    text = DIGITS_RE.sub(lambda m: MASK if hashlib.sha256(m.group(0).encode()).hexdigest() in LEAKED_SHA256 else m.group(0), text)
    return omit_sql(text) if any(w in low for w in SQL_WORDS) else text

REMINDER_RE = re.compile(r"<system-reminder>.*?</system-reminder>", re.S)
INTERRUPT_RE = re.compile(r"\[Request interrupted by user[^\]]*\]\s*")
TYPED_COMMAND_RE = re.compile(r"\s*(?:<command-message>.*?</command-message>\s*)?<command-name>(.*?)</command-name>", re.S)
COMMAND_ARGS_RE = re.compile(r"<command-args>(.*?)</command-args>", re.S)
# Records the harness writes into the person's turn. <task-notification> is a finished
# background task: UserPromptSubmit hands it over as a prompt, with no origin to tell it by.
HARNESS_TAGS = ("<command-name>", "<command-message>", "<command-args>",
                "<local-command-stdout>", "<local-command-caveat>", "<task-notification>")

# Whether the agent ran tests or wrote test files is worth two counts in the
# frontmatter. `node` allows flags before
# `--test` because the template runs one file as `node --import <hook> --test`.
TEST_RUN_RE = re.compile(r"\b(?:p?npm (?:run )?test|node\b[^|;&\n]*\s--test|playwright test|vitest|jest|pytest)(?![\w.-])")
TEST_FILE_RE = re.compile(r"\.(?:test|spec)\.[^/]+$|(?:^|/)test_[^/]*\.py$|(?:^|/)(?:e2e|__tests__)/")


def clean_prompt(text, typed=False):
    """Strip machine noise from a user entry; return None if nothing human remains."""
    command = TYPED_COMMAND_RE.match(text) if typed else None
    if command:  # a slash command someone typed, shown as they typed it
        args = COMMAND_ARGS_RE.search(text)
        text = f"/{command.group(1).strip().lstrip('/')} {args.group(1).strip() if args else ''}"
    elif text.lstrip().startswith(HARNESS_TAGS):
        return None  # slash-command record or task notice, not a prompt
    text = REMINDER_RE.sub("", text)
    text = INTERRUPT_RE.sub("", text)
    text = text.strip()
    return text or None


def typed_by_person(o):
    """True when Claude Code says a human sent it. Older versions recorded no origin."""
    origin = o.get("origin")
    return isinstance(origin, dict) and origin.get("kind") == "human"


def queued_prompt(o):
    """A prompt typed while the agent was mid-turn, or None.

    Claude Code records it as an attachment, not a user message. Subagents hand
    their reports back the same way, marked isMeta with a "peer" origin.
    """
    a = o.get("attachment") if o.get("type") == "attachment" else None
    if not isinstance(a, dict) or a.get("type") != "queued_command" or a.get("commandMode") != "prompt":
        return None
    if a.get("isMeta") or (a.get("origin") is not None and not typed_by_person(a)):
        return None
    return text_from_content(a.get("prompt"))


# ----------------------------- tool calls -----------------------------
# A tool call is logged as one line: its name, and for the tools below the input fields that
# say what it acted on. Every other tool (MCP tools included) is its name alone: their input
# can carry message bodies, SQL or data. No content, old or new string, or output, ever.
TOOL_TARGET = {
    "Bash": ("command",), "Shell": ("command",), "exec_command": ("cmd",), "shell": ("command",),
    "local_shell": ("command",), "Read": ("file_path",), "Edit": ("file_path",), "Write": ("file_path",),
    "MultiEdit": ("file_path",), "NotebookEdit": ("notebook_path",), "view_image": ("path",),
    "apply_patch": ("files",), "Grep": ("pattern", "path"), "Glob": ("pattern", "path"),
    "WebFetch": ("url",), "WebSearch": ("query",), "web_search": ("query",),
    "Agent": ("description",), "Task": ("description",), "Skill": ("skill",),
}
TOOL_LINE_CHARS = 300


def tool_line(name, inp):
    """'Read: src/app.ts', 'Bash: <the command's first line>', or the bare name: redacted, then capped."""
    inp = inp if isinstance(inp, dict) else {}
    parts = [inp[k].strip().splitlines()[0] for k in TOOL_TARGET.get(name, ())
             if isinstance(inp.get(k), str) and inp[k].strip()]
    line = redact(f"{name}: {' in '.join(parts)}" if parts else str(name or "tool"))
    return line if len(line) <= TOOL_LINE_CHARS else line[:TOOL_LINE_CHARS - 1] + "…"


# An exchange is {"prompt", "prts", "steps"}: steps are [timestamp, "text"|"tool", text, message id],
# in the order they happened. Its last text step is the final reply.

def add_text(e, ts, txt, mid=None):
    """An assistant message's text as a step; more of the step before when it is the same message."""
    steps = e["steps"]
    if mid is not None and steps and steps[-1][1] == "text" and steps[-1][3] == mid:
        steps[-1][0], steps[-1][2] = ts, steps[-1][2] + "\n\n" + txt
    else:
        steps.append([ts, "text", txt, mid])


def reply(e):
    """The exchange's final reply step, or None: its last text."""
    return next((s for s in reversed(e["steps"]) if s[1] == "text"), None)


# ----------------------------- transcript -> exchanges -----------------------------

# ----------------------------- Codex -----------------------------
# Same hook payload as Claude Code, a different transcript: ~/.codex/sessions/**/rollout-*.jsonl.
# Codex does not promise that format stays put, so run the tests when it is upgraded.

def codex_meta(path):
    """A Codex transcript's session_meta, or None when the file is not one."""
    try:
        with open(path, errors="replace") as fh:
            o = json.loads(fh.readline())
    except (OSError, ValueError):
        return None
    meta = o.get("payload") if isinstance(o, dict) and o.get("type") == "session_meta" else None
    return meta if isinstance(meta, dict) else None


CODEX_LINES = ('"UserMessage"', '"user_message"', '"assistant"', '"function_call"', '"custom_tool_call"',
               '"local_shell_call"', '"web_search_call"')
# Newer Codex runs its tools from a JavaScript cell (custom tool "exec"): each `tools.<name>(...)`
# in it is a call. The cell's own text is never logged: a heredoc or a patch sits in it whole.
CODE_CALL_RE = re.compile(r"\btools\.(\w+)\s*\(")
JS_ARG_RE = {k: re.compile(r"\b" + k + r"""["']?\s*:\s*(["'`])((?:\\.|(?!\1)[^\\])*)\1""") for k in ("cmd", "path")}
PATCH_FILE_RE = re.compile(r"\*\*\* (?:Add|Update|Delete) File: ([^\n\\\"'`]+)")


def codex_calls(pl):
    """[(name, input)] for each tool call a Codex response_item makes."""
    t, name = pl.get("type"), str(pl.get("name") or "")
    if t == "function_call":
        try:
            args = json.loads(pl.get("arguments") or "{}")
        except (TypeError, ValueError):
            args = {}
        args = args if isinstance(args, dict) else {}
        if isinstance(args.get("command"), list):  # shell: ["bash", "-lc", "<script>"]
            args = {"command": str(args["command"][-1]) if args["command"] else ""}
        return [(f"{pl['namespace']}.{name}" if pl.get("namespace") else name, args)]
    if t == "local_shell_call":
        cmd = (pl.get("action") or {}).get("command") or [""]
        return [("local_shell", {"command": str(cmd[-1])})]
    if t == "web_search_call":
        return [("web_search", {"query": (pl.get("action") or {}).get("query")})]
    if t != "custom_tool_call":
        return []
    src = pl.get("input") if isinstance(pl.get("input"), str) else ""
    if name == "apply_patch":
        return [(name, {"files": ", ".join(PATCH_FILE_RE.findall(src))})]
    if name != "exec":
        return [(name, {})]
    found, calls = list(CODE_CALL_RE.finditer(src)), []
    for i, m in enumerate(found):
        arg = src[m.end():found[i + 1].start() if i + 1 < len(found) else len(src)]
        if m.group(1) == "apply_patch":
            calls.append((m.group(1), {"files": ", ".join(PATCH_FILE_RE.findall(arg))}))
            continue
        # A string argument's first line, escapes undone: the rest of a command is never read.
        calls.append((m.group(1), {k: re.sub(r"\\(.)", r"\1", re.split(r"\\n|\n", a.group(2), 1)[0])
                                   for k, r in JS_ARG_RE.items() if (a := r.search(arg))}))
    return calls or [(name, {})]


def codex_turns(path):
    """[timestamp, "user"|"assistant"|"note"|"tool", text] for what was typed, done and said back.

    A note is a progress message mid-turn (phase "commentary"); the turn ends on an
    assistant message (phase "final_answer", or no phase in older Codex). A tool's text
    is its line, redacted already.
    """
    turns = []
    with open(path, errors="replace") as fh:
        for line in fh:
            if not any(k in line for k in CODEX_LINES):
                continue
            try:
                o = json.loads(line)
            except ValueError:
                continue
            pl = o.get("payload") if isinstance(o.get("payload"), dict) else {}
            item = pl.get("item") if isinstance(pl.get("item"), dict) else {}
            ts, role, txt = o.get("timestamp") or "", None, None
            if o.get("type") == "event_msg" and pl.get("type") == "item_completed" and item.get("type") == "UserMessage":
                # Only what a person (or an orchestrator) sent: AGENTS.md, environment
                # and skill text reach the model as user messages but not as this.
                parts = [c.get("text") or "" for c in item.get("content") or [] if isinstance(c, dict)]
                role, txt = "user", "\n".join(t for t in parts if t) or ("[image]" if parts else "")
            elif o.get("type") == "event_msg" and pl.get("type") == "user_message":  # older Codex
                role, txt = "user", pl.get("message")
            elif o.get("type") == "response_item" and pl.get("type") == "message" and pl.get("role") == "assistant":
                role, txt = "note" if pl.get("phase") == "commentary" else "assistant", "\n".join(c.get("text") or "" for c in pl.get("content") or [] if isinstance(c, dict))
            elif o.get("type") == "response_item":
                turns += [[ts, "tool", tool_line(n, a)] for n, a in codex_calls(pl)]
            if role and isinstance(txt, str) and txt.strip():
                turns.append([ts, role, txt.strip()])
    return turns


def codex_step(e, ts, role, txt):
    """A Codex turn after a prompt, as the prompt's next step."""
    if role == "tool":
        e["steps"].append([ts, "tool", txt, None])
    else:
        add_text(e, ts, redact(txt))


def codex_exchanges(path):
    """read_exchanges for a Codex transcript: each prompt, and what followed it."""
    exchanges = []
    for ts, role, txt in codex_turns(path):
        if role == "user":
            txt = clean_prompt(txt)
            if txt:
                exchanges.append({"prompt": redact(txt), "prts": ts, "steps": []})
        elif exchanges:
            codex_step(exchanges[-1], ts, role, txt)
            if role == "assistant":
                exchanges[-1]["fts"] = ts  # a final answer: the turn is over
    return exchanges, None, None


def codex_home(path):
    """The sessions folder a Codex transcript is filed under (<home>/sessions/YYYY/MM/DD/rollout-*.jsonl)."""
    return os.path.abspath(os.path.join(os.path.dirname(path), "..", "..", ".."))


def codex_subagent_entries(path, meta):
    """Codex files a subagent (or a guardian review) as its own session naming its parent thread."""
    started = parse_ts(meta.get("timestamp"))
    out = []
    for other in glob.glob(os.path.join(glob.escape(codex_home(path)), "*", "*", "*", "rollout-*.jsonl")):
        if started and os.path.getmtime(other) < started.timestamp():
            continue  # finished before this session began
        m = codex_meta(other)
        if not m or not m.get("parent_thread_id") or m["parent_thread_id"] != meta.get("id"):
            continue
        agent = re.sub(r"[^A-Za-z0-9_-]", "", str(m.get("id") or ""))[:40] or "unknown"
        mine = []
        for ts, role, txt in codex_turns(other):
            if role == "user":
                mine.append((agent, {"prompt": redact(f"Subagent {m.get('thread_source') or ''}\n\n{txt}"), "prts": ts, "steps": []}))
            elif mine:
                codex_step(mine[-1][1], ts, role, txt)
        out += mine
    return sorted(out, key=lambda s: s[1]["prts"])


# ----------------------------- Cursor -----------------------------
# Cursor's hooks (.cursor/hooks.json) hand over the prompt and each reply as text, and Cursor
# documents no transcript format to read them back from. So the hook keeps its own transcript:
# each payload's text, one JSON line per event, in <git common dir>/cursor-sessions/<id>.jsonl,
# shared by the clone's worktrees and never committed. Its stop event carries no text at all.

CURSOR_DIR = "cursor-sessions"
# The event, and the field holding its text. A tool event's is its tool line, made before
# anything is kept: tool_input and tool_output never reach the file.
CURSOR_TEXT = {"beforeSubmitPrompt": "prompt", "afterAgentResponse": "text", "subagentStop": "summary",
               "postToolUse": "tool", "postToolUseFailure": "tool"}
CURSOR_FIELDS = ("hook_event_name", "prompt", "text", "tool", "subagent_type", "description", "task", "summary",
                 "agent_transcript_path")


def is_cursor(path):
    return os.path.basename(os.path.dirname(path)) == CURSOR_DIR


def cursor_record(data, project_root):
    """Keep a Cursor hook's text in its session's transcript: the transcript's path, or None when there is no text."""
    need = CURSOR_TEXT.get(data.get("hook_event_name"))
    if need == "tool":
        data = {**data, "tool": tool_line(data.get("tool_name"), data.get("tool_input"))}
    sid = data.get("conversation_id") or data.get("session_id")
    common = git_common_dir(project_root)
    if not need or not isinstance(data.get(need), str) or not data[need].strip() or not sid or not common:
        return None
    path = os.path.join(common, CURSOR_DIR, file_id(sid) + ".jsonl")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as fh:
        fh.write(json.dumps({"ts": now_iso(), **{k: data[k] for k in CURSOR_FIELDS if isinstance(data.get(k), str)}}) + "\n")
    return path


def cursor_events(path):
    with open(path, errors="replace") as fh:
        for line in fh:
            try:
                o = json.loads(line)
            except ValueError:
                continue
            if isinstance(o, dict):
                yield o


def cursor_exchanges(path):
    """read_exchanges for a Cursor session: each prompt, then its replies and tool calls."""
    exchanges = []
    for o in cursor_events(path):
        kind = CURSOR_TEXT.get(o.get("hook_event_name"))
        txt = str(o.get(kind) or "").strip() if kind else ""
        if kind == "prompt":
            txt = clean_prompt(txt)
            if txt:
                exchanges.append({"prompt": redact(txt), "prts": o.get("ts"), "steps": []})
        elif kind in ("text", "tool") and exchanges and txt:
            exchanges[-1]["steps"].append([o.get("ts"), kind, redact(txt), None])
    return exchanges, None, None


def cursor_subagent_entries(path):
    """A Cursor subagent's task and the summary it ended with, from its subagentStop."""
    out = []
    for n, o in enumerate(cursor_events(path)):
        if o.get("hook_event_name") != "subagentStop":
            continue
        stem = os.path.splitext(os.path.basename(str(o.get("agent_transcript_path") or "")))[0]
        agent = re.sub(r"[^A-Za-z0-9_-]", "", stem)[:40] or f"subagent-{n}"
        label = f"Subagent {o.get('subagent_type') or ''}: {o.get('description') or ''}".strip()
        ts, summary = o.get("ts") or "", redact(str(o.get("summary") or "").strip())
        out.append((agent, {"prompt": redact(f"{label}\n\n{o.get('task') or ''}".strip()), "prts": ts,
                            "steps": [[ts, "text", summary, None]] if summary else []}))
    return out


def claude_steps(e, o, scrub=redact):
    """One assistant line's text and tool calls, in order, as steps of exchange e. The text goes through scrub."""
    m = o.get("message") if isinstance(o.get("message"), dict) else {}
    c, ts, mid = m.get("content"), o.get("timestamp"), m.get("id")
    text = []
    def flush():
        if "\n".join(text).strip():
            add_text(e, ts, scrub("\n".join(text).strip()), mid)
        text.clear()
    for it in [{"type": "text", "text": c}] if isinstance(c, str) else c if isinstance(c, list) else []:
        if isinstance(it, dict) and it.get("type") == "text" and isinstance(it.get("text"), str):
            text.append(it["text"])
        elif isinstance(it, dict) and it.get("type") == "tool_use":
            flush()
            e["steps"].append([ts, "tool", tool_line(it.get("name"), it.get("input")), None])
    flush()


def read_exchanges(path):
    """Parse a transcript JSONL into ([{prompt, prts, steps}], test_runs, test_files_written)."""
    if is_cursor(path):
        return cursor_exchanges(path)
    if codex_meta(path):
        return codex_exchanges(path)
    exchanges, current = [], None
    test_runs, test_files = 0, set()
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            if o.get("isSidechain"):
                continue
            t = o.get("type")
            m = o.get("message")
            c = m.get("content") if t == "assistant" and isinstance(m, dict) else None
            for it in c if isinstance(c, list) else []:
                inp = it.get("input") if isinstance(it, dict) and it.get("type") == "tool_use" else None
                if not isinstance(inp, dict):
                    continue
                if it.get("name") == "Bash" and TEST_RUN_RE.search(str(inp.get("command", ""))):
                    test_runs += 1
                elif it.get("name") in ("Write", "Edit", "MultiEdit") and TEST_FILE_RE.search(str(inp.get("file_path", ""))):
                    test_files.add(inp["file_path"])
            raw = queued_prompt(o)
            if raw is None and t == "user" and is_real_prompt(o):
                raw = text_from_content(o["message"]["content"])
            if raw is not None:
                txt = clean_prompt(raw.strip(), typed=typed_by_person(o))
                if txt is None:
                    continue
                current = {"prompt": redact(txt), "prts": o.get("timestamp"), "steps": []}
                exchanges.append(current)
            elif t == "assistant" and current is not None:
                claude_steps(current, o)
    return exchanges, test_runs, len(test_files)


REPORT_TOOLS = ("SubagentHandback", "StructuredOutput")  # most subagents report through a tool call


def subagent_turns(path):
    """One subagent transcript as its exchanges: each task, then the subagent's text and tool calls.

    Redacted already, as it is cached. A report sent through REPORT_TOOLS is the
    subagent's text, so it can be the result.
    """
    turns = []
    with open(path, errors="replace") as fh:
        for line in fh:
            # Most of a subagent file is request blobs: skip them without parsing.
            if '"type":"user"' not in line and '"type":"assistant"' not in line:
                continue
            try:
                o = json.loads(line)
            except ValueError:
                continue
            t, m = o.get("type"), o.get("message")
            if t not in ("user", "assistant") or o.get("isMeta") or not isinstance(m, dict):
                continue
            c = m.get("content")
            if t == "assistant":
                if not turns:  # its task was not recorded as one: the reply still counts
                    turns.append({"prompt": "", "prts": o.get("timestamp") or "", "steps": []})
                items = []
                for it in c if isinstance(c, list) else [{"type": "text", "text": c}] if isinstance(c, str) else []:
                    if isinstance(it, dict) and it.get("type") == "tool_use" and it.get("name") in REPORT_TOOLS:
                        report = it.get("input") or {}
                        msg = report.get("message") if isinstance(report, dict) else None
                        it = {"type": "text", "text": msg if isinstance(msg, str) else json.dumps(report, indent=2)}
                    items.append(it)
                # Each line its own text (no id): the result is the last line's, as it always was.
                claude_steps(turns[-1], {**o, "message": {**m, "content": items, "id": None}})
            elif t == "user":
                txt = text_from_content(c)
                if txt and txt.strip():
                    turns.append({"prompt": redact(txt.strip()), "prts": o.get("timestamp") or "", "steps": []})
    return [e for e in turns if e["prompt"] or e["steps"]]


def subagent_entries(transcript_path):
    """[(agent id, exchange)] for this session's subagents, each task with what followed it, oldest first.

    Their conversations are kept in <session>/subagents/ beside the transcript.
    Those files reach tens of MB and this runs on every reply, so each is parsed
    once and its text cached beside it until its size or mtime changes. The cache
    holds it redacted, so no secret the redaction knows is written there, and it is
    redacted again on every build, by the rules of the day.
    """
    sub_dir = os.path.join(os.path.splitext(transcript_path)[0], "subagents")
    if not os.path.isdir(sub_dir):
        return []
    # It holds text redacted by this file's rules, so it is this file's: another version of
    # the logger, or an older one's cache, is not read, and goes when this one is written.
    with open(__file__, "rb") as fh:
        cache_path = os.path.join(sub_dir, f"log-session-cache.{hashlib.sha256(fh.read()).hexdigest()[:12]}.json")
    try:
        with open(cache_path) as fh:
            cache = json.load(fh)
    except (OSError, ValueError):
        cache = {}
    fresh, out = {}, []
    for path in sorted(glob.glob(os.path.join(glob.escape(sub_dir), "**", "agent-*.jsonl"), recursive=True)):
        try:
            st = os.stat(path)
            key = os.path.relpath(path, sub_dir)
            hit = cache.get(key) if isinstance(cache, dict) else None
            turns = hit[2] if hit and hit[:2] == [st.st_mtime_ns, st.st_size] else subagent_turns(path)
            fresh[key] = [st.st_mtime_ns, st.st_size, turns]
        except OSError:
            continue  # vanished mid-run: the main log still gets written
        stem = os.path.splitext(path)[0]
        agent = re.sub(r"[^A-Za-z0-9_-]", "", os.path.basename(stem)[len("agent-"):])[:40] or "unknown"
        try:
            with open(stem + ".meta.json") as fh:
                meta = json.load(fh)
            label = f"Subagent {meta.get('agentType', '')}: {meta.get('description', '')}".strip()
        except (OSError, ValueError, AttributeError):
            label = "Subagent"
        for e in turns:
            out.append((agent, {"prompt": redact(f"{label}\n\n{REMINDER_RE.sub('', e['prompt']).strip()}".strip()), "prts": e["prts"],
                                "steps": [[ts, kind, redact(txt), mid] for ts, kind, txt, mid in e["steps"]]}))
    if fresh != cache:
        try:
            with open(cache_path + ".tmp", "w") as fh:
                json.dump(fresh, fh)
            os.replace(cache_path + ".tmp", cache_path)
            for old in glob.glob(os.path.join(glob.escape(sub_dir), "log-session-cache.*.json")):
                if old != cache_path:
                    os.remove(old)
        except OSError:
            pass
    return sorted(out, key=lambda s: s[1]["prts"])


def tool_count(exchanges):
    return sum(s[1] == "tool" for e in exchanges for s in e["steps"])


def log_head(fm, part=None):
    """A log's frontmatter and title, as lines: of the whole log, or of its part `part`."""
    d = dict(fm)
    return ["---", *[f"{k}: {v}" for k, v in fm], "---", "",
            f"# {d['agent'].capitalize()} Session Log - {d['date']}" + (f" (part {part})" if part else ""), "",
            f"Session: `{d['session_id'][:8]}` | Project: `{d['project']}` | Author: `{d['author']}`", "", "---", ""]


def build_log(exchanges, session_id, project_root, test_runs, test_files_written, subagents=(), agent="claude"):
    """Return (filename, frontmatter, entries) for a parsed session, or (None, None, None) if empty.

    frontmatter is [(key, value)]. entries are [(key, timestamp, lines)] in order; an entry's key is
    what it says and who said it, whatever its number, time or interim/final mark, so the entries a
    part already written holds are known again (part_keys).
    """
    if not exchanges:
        return None, None, None
    tool_calls = tool_count(exchanges) + tool_count(x for _, x in subagents)

    project = remote_repo_name(project_root) or "unknown"
    author = author_for(project_root)

    def words(s):
        return len(s.split())

    prompts = [e["prompt"] for e in exchanges]
    replies = [reply(e) for e in exchanges]
    responses = [r[2] if r else "" for r in replies]

    p_chars = [len(p) for p in prompts]
    p_words = [words(p) for p in prompts]
    r_chars = [len(r) for r in responses if r]

    total_p_chars, total_p_words = sum(p_chars), sum(p_words)
    total_r_chars = sum(r_chars)
    n = len(prompts)

    code = sum(1 for p in prompts if "```" in p)
    paths = sum(1 for p in prompts if re.search(r"\b[\w./-]+\.(tsx?|jsx?|py|json|md|css|s?css|html|sql|sh|ya?ml|toml)\b", p) or re.search(r"\b\w[\w-]*/[\w./-]+", p))
    urls = sum(1 for p in prompts if re.search(r"https?://", p))
    long_c = sum(1 for p in prompts if words(p) > LONG_WORDS)
    pasted = sum(1 for p in prompts if words(p) > LONG_WORDS and "\n" in p)

    first_pts, last_pts = exchanges[0]["prts"], exchanges[-1]["prts"]
    fdt, ldt = parse_ts(first_pts), parse_ts(last_pts)
    dur = round((ldt - fdt).total_seconds() / 60.0, 1) if (fdt and ldt) else 0.0
    last_type = "assistant" if replies[-1] else "user"

    # filename / date come from the session's last local activity
    end_local = to_local(parse_ts((replies[-1] or [None])[0] or last_pts)) or datetime.now().astimezone()
    fname = f"{end_local.strftime('%Y-%m-%d_%H-%M-%S')}_{session_id}.md"
    date_str = end_local.strftime("%Y-%m-%d")

    def ratio(a, b):
        return round(a / b, 2) if b else 0.0

    fm = [
        ("session_id", session_id),
        ("agent", agent),
        ("date", date_str),
        ("author", author),
        ("project", project),
        ("last_entry_type", last_type),
        ("total_exchanges", n),
        ("generated_at", datetime.now().isoformat()),
        ("first_prompt_time", first_pts),
        ("last_prompt_time", last_pts),
        ("session_duration_minutes", dur),
        ("total_prompt_chars", total_p_chars),
        ("total_prompt_words", total_p_words),
        ("avg_prompt_length_chars", round(total_p_chars / n, 1)),
        ("avg_prompt_length_words", round(total_p_words / n, 1)),
        ("longest_prompt_words", max(p_words) if p_words else 0),
        ("shortest_prompt_words", min(p_words) if p_words else 0),
        ("total_response_chars", total_r_chars),
        ("avg_response_length_chars", round(total_r_chars / n, 1)),
        ("response_to_prompt_ratio", ratio(total_r_chars, total_p_chars)),
        ("prompts_with_code_blocks", code),
        ("prompts_with_file_paths", paths),
        ("prompts_with_urls", urls),
        ("prompts_with_long_content", long_c),
        ("likely_pasted_count", pasted),
        *([("test_runs", test_runs), ("test_files_written", test_files_written)] if test_runs is not None else []),
        ("subagents", len({agent for agent, _ in subagents})),
        ("tool_calls", tool_calls),  # the subagents' included
    ]

    id8 = session_id[:8]
    out = []

    def entry(num, ts, txt, attrs="", kind="text", by=""):
        dt = to_local(parse_ts(ts))
        return [(("RESPONSE", by, kind, txt), ts, ["", f"[CLAUDE_LOG_ENTRY type=RESPONSE num={num} session={id8}{attrs}]",
                 f"timestamp: {ts or ''}", f"time: {dt.strftime('%Y-%m-%d %H:%M') if dt else ''}", f"chars: {len(txt)}", "", txt, ""])]

    # Everything after a prompt is the agent's, so a RESPONSE entry: only PROMPT entries are
    # counted as the person's. The final reply alone has no part=, so everything that reads
    # replies (MOAD, logged()) reads only it; text before it is part=interim, a tool call part=tool.
    def step_out(num, s, last, by=""):
        sub = f" subagent={by}" if by else ""
        part = "tool" if s[1] == "tool" else ("result" if sub else "") if s is last else "interim"
        return entry(num, s[0], s[2], f"{sub} part={part}" if part else sub, s[1], by)

    def section(num, agent, x):
        last = reply(x)
        return entry(num, x["prts"], x["prompt"], f" subagent={agent} part=task", "task", agent) + \
            [en for s in x["steps"] for en in step_out(num, s, last, agent)]

    path_re = re.compile(r"\b\w[\w-]*/[\w./-]+")
    url_re = re.compile(r"https?://")
    pending = list(subagents)
    for i, e in enumerate(exchanges, 1):
        p = e["prompt"]
        pdt = to_local(parse_ts(e["prts"]))
        has_code = "```" in p
        has_paths = bool(path_re.search(p))
        has_urls = bool(url_re.search(p))
        is_pasted = words(p) > LONG_WORDS and "\n" in p
        out.append((("PROMPT", "", "prompt", p), e["prts"], ["",
                f"[CLAUDE_LOG_ENTRY type=PROMPT num={i} session={id8}]",
                f"timestamp: {e['prts']}",
                f"time: {pdt.strftime('%Y-%m-%d %H:%M') if pdt else ''}",
                f"chars: {len(p)}",
                f"words: {words(p)}",
                f"has_code_block: {has_code}",
                f"has_file_paths: {has_paths}",
                f"has_urls: {has_urls}",
                f"likely_pasted: {is_pasted}",
                "", p, ""]))
        # A subagent started under this prompt goes in whole (its task, its text and tool calls,
        # its result) at the time it started, among the prompt's own steps.
        until = exchanges[i]["prts"] if i < n else None
        mine = []
        while pending and (until is None or (pending[0][1]["prts"] or "") < (until or "")):
            mine.append(pending.pop(0))
        last = reply(e)
        for s in e["steps"]:
            while mine and (mine[0][1]["prts"] or "") < (s[0] or ""):
                out += section(i, *mine.pop(0))
            out += step_out(i, s, last)
        for sub in mine:
            out += section(i, *sub)

    return fname, fm, out


# MOAD reads no file over 5 MiB (MAX_LOG_BYTES in src/lib/claude-logs/state.ts), GitHub refuses one
# over 100 MB, and every version of a log stays in git. So a log past this is written in parts, split
# between entries: on real sessions only an orchestrator that ran hundreds of subagents gets there.
# A part once full is closed: named by its first entry's time, its frontmatter only what never
# changes, and never written again, so git keeps one copy of it. Only the newest part is rewritten;
# it carries the session's totals and names the parts before it (earlier_parts), which is how MOAD
# finds them. HEAD_ROOM is kept for a part's frontmatter, that list included.
LOG_BUDGET = 4 * 1024 * 1024
HEAD_ROOM = 64 * 1024
# How alike (difflib's ratio) a closed part's entry and an entry at the same time must be to be
# taken as one: a redaction change moves a few spans, while two different entries share little.
# Without autojunk: on a text over 200 characters it drops every common character, and a reply
# that differs by one blanked token scored under half.
ALIKE = 0.5
NAME_TIME = "%Y-%m-%d_%H-%M-%S"
FRONT_FIELD_RE = re.compile(r"^(\w+): (.*)$", re.M)
PART_ENTRY_RE = re.compile(r"\n\[CLAUDE_LOG_ENTRY type=(PROMPT|RESPONSE) num=\d+ session=[^\s\]]+((?: \w+=[^\s\]]+)*)\]\n"
                           r"((?:\w+: [^\n]*\n)*)\n")


def front_fields(text):
    end = text.find("\n---\n", 4) if text.startswith("---\n") else -1
    return dict(FRONT_FIELD_RE.findall(text[4:end])) if end > 0 else {}


def is_closed_part(text):
    f = front_fields(text)
    return "part" in f and "earlier_parts" not in f


def part_keys(text):
    """The keys (see build_log) of the entries a written part holds, each with its timestamp. Each
    entry's text is read by its chars: count, so a prompt that quotes a log entry is still one entry."""
    keys, at = [], 0
    while (m := PART_ENTRY_RE.search(text, at)):
        meta = dict(FRONT_FIELD_RE.findall(m.group(3)))
        attrs = dict(a.split("=", 1) for a in m.group(2).split())
        at = m.end() + int(meta.get("chars") or 0)
        kind = "prompt" if m.group(1) == "PROMPT" else attrs.get("part") if attrs.get("part") in ("tool", "task") else "text"
        keys.append(((m.group(1), attrs.get("subagent", ""), kind, text[m.end():at]), meta.get("timestamp", "")))
    return keys


def entries_bytes(lines):
    return len("\n".join(lines).encode()) + 1  # as "\n".join(...) + "\n" writes them


def after(name, prev):
    """A part's name time, made later than the part before it: entries are in order of when each
    prompt, call or subagent started, so a part can begin earlier than the one before it ends."""
    if prev and name <= prev:
        return (datetime.strptime(prev, NAME_TIME) + timedelta(seconds=1)).strftime(NAME_TIME)
    return name


def read_text(path):
    try:
        with open(path, errors="replace", newline="") as fh:  # newline="": a \r in an entry keeps its chars: count true
            return fh.read()
    except OSError:
        return None

GENERATED_AT_RE = re.compile(r"^generated_at: .*$", re.M)
TOTAL_EXCHANGES_RE = re.compile(r"^total_exchanges: (\d+)$", re.M)
REPLY_TS_RE = re.compile(r"^\[CLAUDE_LOG_ENTRY type=RESPONSE num=\d+ session=[^\s\]]+\]\ntimestamp: (\S*)$", re.M)


def logged(paths):
    """(prompts, time of the last reply) the logs already written for a session hold."""
    prompts, replied = 0, ""
    for p in paths:
        try:
            with open(p, errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        m = TOTAL_EXCHANGES_RE.search(text)
        prompts = max(prompts, int(m.group(1)) if m else 0)
        replied = max([replied, *REPLY_TS_RE.findall(text)])
    return prompts, replied


LOG_DIRS = (".claude-logs", ".codex-logs")  # where every agent logs, then where Codex logged before
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def file_id(sid):
    """A session id as a log's file name holds it: a UUID, the only shape MOAD reads back
    (sessionFromPath). Claude and Codex ids are UUIDs already. Any other id (Cursor documents
    only "string") becomes one, so its log is neither lost to MOAD nor named like another's."""
    s = str(sid).strip().lower()
    return s if UUID_RE.fullmatch(s) else str(uuid.uuid5(uuid.NAMESPACE_URL, str(sid)))


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_session(transcript_path, project_root, session_id=None, force=False, grow=False,
                  prompt=None, last_reply=None, dry_run=False):
    """Write or refresh a session's log; the path written, or None when it would not change.

    force rewrites an existing log (the hooks). grow rewrites one only when the
    transcript now holds more prompts than it, or for Codex a newer final answer
    (the pre-push check): a session with no hook, Codex, or a prompt that arrived
    mid-turn still ships whole, and a push that adds nothing new is not refused
    over a regenerated timestamp.

    prompt and last_reply are the hook's own copies of UserPromptSubmit's prompt and
    Stop's last reply. Each can reach the transcript after the hook has read it: a
    session's first prompt arrives before its transcript exists at all.

    dry_run decides exactly as a real run would, and writes nothing.
    """
    found = os.path.exists(transcript_path)
    codex = codex_meta(transcript_path) if found else None
    agent = "codex" if codex else "cursor" if is_cursor(transcript_path) else "claude"
    if codex:
        if codex.get("parent_thread_id"):
            return None  # a subagent: it is logged inside the session that started it
        session_id = codex.get("id") or session_id
    session_id = file_id(session_id or os.path.splitext(os.path.basename(transcript_path))[0])
    outdir = os.path.join(project_root, LOG_DIRS[0])
    # This session's log under any name: so a re-run replaces it rather than sitting a second
    # copy beside it. That includes a Codex log from before every agent shared .claude-logs/: a
    # backfill leaves it be, and a session that goes on moves to .claude-logs/.
    existing = [p for d in LOG_DIRS for p in glob.glob(os.path.join(project_root, d, f"*_{session_id}.md"))]
    if agent == "claude":  # older Claude loggers named a log by the id's first 8 characters; nothing else does
        existing += glob.glob(os.path.join(outdir, f"*_{session_id[:8]}.md"))
    if existing and not force and not grow:
        return None  # already logged (backfill skips), checked before the transcript is read
    use_local_secrets(project_root)
    exchanges, test_runs, test_files_written = read_exchanges(transcript_path) if found else ([], None, None)
    txt = clean_prompt(prompt.strip()) if isinstance(prompt, str) else None
    if txt and (not exchanges or exchanges[-1]["prompt"] != redact(txt)):
        exchanges.append({"prompt": redact(txt), "prts": now_iso(), "steps": []})
    said = redact(last_reply.strip()) if isinstance(last_reply, str) and last_reply.strip() else None
    # Stop's reply, when the transcript does not end on it yet: the turn's final reply, and the
    # text the transcript does end on an earlier one.
    if said and exchanges and (reply(exchanges[-1]) or [0, 0, ""])[2].split() != said.split():
        exchanges[-1]["steps"].append([now_iso(), "text", said, None])
    if not exchanges:
        return None
    if existing and not force:
        prompts, replied = logged(existing)
        # Codex marks its final answers, so a newer one is a finished turn's reply. Claude's
        # transcript does not: refreshing on its newer text would refuse every push the agent
        # makes mid-turn, and again after it commits, since it says something in between.
        newer = codex and max(e.get("fts", "") for e in exchanges) > replied
        if len(exchanges) <= prompts and not newer:
            return None  # the log already holds every prompt and reply
    subagents = (codex_subagent_entries(transcript_path, codex) if codex else
                 cursor_subagent_entries(transcript_path) if agent == "cursor" else subagent_entries(transcript_path))
    fname, fm, ents = build_log(exchanges, session_id, project_root, test_runs, test_files_written, subagents, agent)
    os.makedirs(outdir, exist_ok=True)
    existing = sorted(set(existing), key=os.path.basename)
    texts = {p: read_text(p) for p in existing}
    closed = [p for p in existing if os.path.dirname(p) == outdir and is_closed_part(texts[p] or "")]
    live = [p for p in existing if p not in closed]
    # What the closed parts hold is never written again; the rest fills the parts after them.
    # An entry is matched by its text and time, then its text alone (Stop's reply can reach
    # the transcript at a later time). A part closed under older redaction holds its entries
    # as that left them, so what is left is matched redacted today's way, then by time with
    # the closest text (see held_alike).
    left = [k for p in closed for k in part_keys(texts[p])]
    def held(rest, entry_key, closed_key):
        pool = {}
        for i, c in enumerate(left):
            pool.setdefault(closed_key(c), []).append(i)
        out, used = [], set()
        for e in rest:
            if pool.get(entry_key(e)):
                used.add(pool[entry_key(e)].pop())
            else:
                out.append(e)
        left[:] = [c for i, c in enumerate(left) if i not in used]
        return out
    rest = held(ents, lambda e: (*e[0], e[1] or ""), lambda c: (*c[0], c[1]))
    if rest and left:
        rest = held(rest, lambda e: e[0], lambda c: c[0])
    if rest and left:  # by time too: different lines can redact the same ([code omitted])
        rest = held(rest, lambda e: (*e[0], e[1] or ""), lambda c: (*c[0][:3], redact(c[0][3]), c[1]))
    def alike(e, c):
        """difflib's ratio, but ALIKE for a text today's rules blank whole: [code omitted] reads like
        nothing (a SQL line an older version cut before it read as SQL), so it is taken by its time,
        after any closer text."""
        return ALIKE if e[0][3] in (SQL_OMITTED, MASK) else difflib.SequenceMatcher(None, e[0][3], redact(c[0][3]), autojunk=False).ratio()
    def held_alike(rest):
        """By kind and time, each closed entry to the most alike text at its time (a tool line an
        older version cut before it wrote the home folder as ~), and to none less than ALIKE alike:
        a new entry that shares a closed one's time is written, not dropped in its place."""
        pool = {}
        for i, c in enumerate(left):
            pool.setdefault((*c[0][:3], c[1]), []).append(i)
        pairs = sorted((-alike(e, left[i]), j, i) for j, e in enumerate(rest) for i in pool.get((*e[0][:3], e[1] or ""), ()))
        used, gone = set(), set()
        for score, j, i in pairs:
            if -score >= ALIKE and i not in used and j not in gone:
                used.add(i)
                gone.add(j)
        left[:] = [c for i, c in enumerate(left) if i not in used]
        return [e for j, e in enumerate(rest) if j not in gone]
    if rest and left:
        rest = held_alike(rest)
    chunks, size = [[]], 0
    for key, ts, lines in rest:
        n = entries_bytes(lines)
        if chunks[-1] and size + n > LOG_BUDGET - HEAD_ROOM:
            chunks.append([])
            size = 0
        chunks[-1].append((ts, lines))
        size += n
    names, writes, d = [os.path.basename(p) for p in closed], {}, dict(fm)
    for chunk in chunks[:-1]:  # full now: written this once
        dt = to_local(parse_ts(chunk[0][0]))
        name = after(dt.strftime(NAME_TIME) if dt else fname[:19], names[-1][:19] if names else None)
        head = log_head([("session_id", session_id), ("agent", agent), ("part", len(names) + 1), ("date", name[:10]),
                         ("author", d["author"]), ("project", d["project"])], len(names) + 1)
        names.append(f"{name}_{session_id}.md")
        writes[os.path.join(outdir, names[-1])] = "\n".join(head + [l for _, ls in chunk for l in ls]) + "\n"
    prev = names[-1][:19] if names else None
    if names:
        fm = [*fm[:2], ("part", len(names) + 1), ("earlier_parts", " ".join(names)), *fm[2:]]
    text = "\n".join(log_head(fm, len(names) + 1 if names else None) + [l for _, ls in chunks[-1] for l in ls]) + "\n"
    # Keep the name the session already has while its date still holds, so a commit
    # shows a changed file rather than a delete and an add after every reply. A
    # session that goes on into a new day moves to a name with that day: MOAD reads
    # only logs whose filename date is inside its window. The newest part is named
    # after every closed one.
    same_day = [p for p in live if os.path.basename(p)[:10] == fname[:10] and os.path.dirname(p) == outdir
                and (prev is None or os.path.basename(p)[:19] > prev)]
    path = same_day[0] if same_day else os.path.join(outdir, f"{after(fname[:19], prev)}_{session_id}.md")
    current = texts[path] if path in texts else read_text(path)
    # A run that changes nothing but generated_at (SessionEnd after Stop) leaves the
    # file alone, so a log committed and pushed is not dirty again for no reason.
    unchanged = current is not None and GENERATED_AT_RE.sub("", current) == GENERATED_AT_RE.sub("", text)
    stale = [p for p in live if p != path and p not in writes]
    if unchanged and not stale and not writes:
        return None
    if dry_run:
        return path
    if not unchanged:
        writes[path] = text
    for p, body in writes.items():
        tmp = f"{p}.{os.getpid()}.tmp"
        with open(tmp, "w") as fh:
            fh.write(body)
        os.replace(tmp, p)
    for old in stale:
        try:
            os.remove(old)
        except OSError:
            pass
    return path


# ----------------------------- locating things -----------------------------

def git_toplevel(path):
    """The git checkout root for `path`, asked of git itself.

    `git rev-parse --show-toplevel` rather than walking up for a `.git`
    DIRECTORY, because in a worktree or submodule `.git` is a FILE — the walk-up
    misses it and the log lands in a parent repo or nowhere sensible.
    """
    if not path or not os.path.isdir(path):
        return None
    try:
        out = subprocess.run(
            ["git", "-C", path, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=3,
        )
    except Exception:
        return None
    top = out.stdout.strip()
    return os.path.realpath(top) if out.returncode == 0 and top else None


def git_common_dir(path):
    """The .git a checkout shares with its worktrees."""
    try:
        out = subprocess.run(["git", "-C", path, "rev-parse", "--path-format=absolute", "--git-common-dir"],
                             capture_output=True, text=True, timeout=3)
    except Exception:
        return None
    return os.path.realpath(out.stdout.strip()) if out.returncode == 0 else None


def repo_name(project_root):
    """The repo's folder name, read from the .git it shares: a worktree's own folder is named for its branch."""
    common = git_common_dir(project_root)
    if not common:
        return os.path.basename(project_root)
    name = os.path.basename(common)
    return os.path.basename(os.path.dirname(common)) if name == ".git" else re.sub(r"\.git$", "", name)


def remote_repo_name(project_root):
    """The repo's name on its remote (8x-moad from git@github.com:8xsocial/8x-moad.git), else repo_name."""
    try:
        out = subprocess.run(["git", "-C", project_root, "remote", "get-url", "origin"],
                             capture_output=True, text=True, timeout=3)
        url = out.stdout.strip().rstrip("/") if out.returncode == 0 else ""
    except Exception:
        url = ""
    return re.sub(r"\.git$", "", re.split(r"[/:]", url)[-1]) if url else repo_name(project_root)


def project_root_for(start):
    """The repo this log belongs in — the git checkout you are actually in.

    Read from git so the log lands in the current checkout even when it is a
    worktree or submodule. NOT blindly the directory Claude Code was launched
    from: git run from a non-repo launch dir returns nothing and we fall
    through, which is why launching above the repo does not write logs into
    ~/Documents. Tried in order: the current dir, the project dir Claude Code
    hands us, and the script's own repo (it lives at <repo>/.claude/).
    """
    here = os.path.realpath(start or os.getcwd())
    env = os.environ.get("CLAUDE_PROJECT_DIR")
    script_root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    # The current dir wins only inside the same repo (a worktree of it): an agent
    # that moved to another repo must not leave this conversation there.
    home = git_toplevel(env) or git_toplevel(script_root)
    current = git_toplevel(here)
    if current and (home is None or git_common_dir(current) == git_common_dir(home)):
        return current
    if home:
        return home
    # git unavailable: fall back to an explicit project dir, then here.
    if env and os.path.isdir(env):
        return os.path.realpath(env)
    return here


def encoded(path):
    return re.sub(r"[^A-Za-z0-9]", "-", path)


def transcript_roots():
    """Every folder Claude Code files transcripts under: its default, CLAUDE_CONFIG_DIR's
    (where Orca points each profile), and Orca's profiles even when this shell is not in one."""
    roots = [os.path.expanduser("~/.claude/projects")]
    if os.environ.get("CLAUDE_CONFIG_DIR"):
        roots.append(os.path.join(os.path.expanduser(os.environ["CLAUDE_CONFIG_DIR"]), "projects"))
    roots += sorted(glob.glob(os.path.expanduser("~/Library/Application Support/orca/claude-profiles/*/home/projects")))
    seen, out = set(), []
    for r in roots:
        real = os.path.realpath(r)
        if os.path.isdir(real) and real not in seen:  # an Orca profile can be a link to ~/.claude
            seen.add(real)
            out.append(real)
    return out


def transcript_cwd(path):
    """The directory a Claude transcript says it ran in, from its first lines."""
    try:
        with open(path, errors="replace") as fh:
            for _, line in zip(range(50), fh):
                if '"cwd"' not in line:
                    continue
                try:
                    cwd = json.loads(line).get("cwd")
                except (ValueError, AttributeError):
                    continue
                if isinstance(cwd, str):
                    return cwd
    except OSError:
        pass
    return None


def last_branch(path):
    """The git branch a Claude transcript last recorded, or None. Every entry carries one."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - 65536))
            found = re.findall(rb'"gitBranch":\s*"([^"]*)"', fh.read())
    except OSError:
        return None
    return found[-1].decode(errors="replace") if found else None


def current_branch(project_root):
    try:
        out = subprocess.run(["git", "-C", project_root, "branch", "--show-current"],
                             capture_output=True, text=True, timeout=3)
    except Exception:
        return None
    return out.stdout.strip() or None


def mention_count(path, needle):
    """How often a transcript names the repo's path (0 when it cannot be read)."""
    try:
        with open(path, "rb") as fh:
            return sum(len(needle.findall(line)) for line in fh)
    except OSError:
        return 0


def candidate_transcripts(project_root, min_mentions=MIN_MENTIONS, push=False):
    """Every transcript that plausibly belongs to this repo, with its evidence.

    Returns [(path, mentions)] sorted oldest first.

    With push, only sessions that ran in this checkout and were last on the branch
    being pushed, plus sessions launched in a parent folder: what the pre-push
    check backfills. A session from another worktree or another branch has its log
    on that branch, and writing it here as well would block this push and make the
    two branches conflict when they merge. A parent-folder session never ran this
    repo's hooks, so the push is the only time it gets logged; it is claimed by the
    same evidence as below, whatever branch (owner's decision, 2026-12-11).

    Claude Code stores transcripts under <projects>/<encoded launch dir>.
    Launching the CLI from ~/Documents and working in ~/Documents/8x-moad files
    the session under -Users-hussain-Documents, so this looks in the repo's own
    encoded directory AND in the directory of every ancestor. Ancestor
    directories are shared with other projects, so a transcript found there is
    included only if it actually references this repo's path, more than in
    passing. A worktree of this repo that has since been deleted is claimed by
    the folder its transcript says it ran in, which must name this repo and be
    gone: a worktree that still exists logs its own sessions.
    """
    own = encoded(project_root)
    ancestors = set()
    cur = os.path.dirname(project_root)
    while cur and cur != os.path.dirname(cur):
        ancestors.add(encoded(cur))
        cur = os.path.dirname(cur)
    name = repo_name(project_root)
    # Not followed by a name character: 8x-gmeet must not claim 8x-gmeet-clients-app.
    needle = re.compile(re.escape(project_root.encode()) + rb"(?![\w-])")

    branch = current_branch(project_root) if push else None
    if push and not branch:
        return []  # detached HEAD: no branch to tie a session to

    found = []
    for root in transcript_roots():
        for d in sorted(os.listdir(root)):
            if d != own and d not in ancestors and (push or f"-{encoded(name)}" not in d):
                continue
            for tp in glob.glob(os.path.join(glob.escape(os.path.join(root, d)), "*.jsonl")):
                if d == own:
                    if not push or last_branch(tp) == branch:
                        found.append((tp, None))  # its own directory needs no evidence
                elif d in ancestors:
                    mentions = mention_count(tp, needle)
                    if mentions >= min_mentions:
                        found.append((tp, mentions))
                else:
                    cwd = transcript_cwd(tp)
                    if cwd and name in cwd.split("/") and not os.path.exists(cwd):
                        found.append((tp, None))

    # Codex files every session by date, whatever folder it ran in.
    for tp in glob.glob(os.path.expanduser("~/.codex/sessions/*/*/*/rollout-*.jsonl")):
        meta = codex_meta(tp)
        cwd = meta.get("cwd") if meta and not meta.get("parent_thread_id") else None
        if not isinstance(cwd, str):
            continue
        real = os.path.realpath(cwd)
        inside = (real + "/").startswith(project_root + "/") and git_toplevel(cwd) == project_root
        if inside:
            git = meta.get("git") if isinstance(meta.get("git"), dict) else {}
            if not push or git.get("branch") == branch:  # Codex records the branch once, when the session starts
                found.append((tp, None))
        elif project_root.startswith(real.rstrip("/") + "/"):  # launched in a parent folder: as Claude's are
            mentions = mention_count(tp, needle)
            if mentions >= min_mentions:
                found.append((tp, mentions))
        elif not push and not os.path.exists(cwd) and name in cwd.split("/"):
            found.append((tp, None))

    return sorted(found, key=lambda pair: os.path.getmtime(pair[0]))


# ----------------------------- entry points -----------------------------

def backfill(project_root, force=False, dry_run=False, min_mentions=MIN_MENTIONS, push=False):
    pairs = candidate_transcripts(project_root, min_mentions, push)
    made, skipped = [], []
    for tp, mentions in pairs:
        sid = os.path.splitext(os.path.basename(tp))[0]
        label = f"{sid[:8]}  {os.path.getsize(tp)/1e6:6.1f}MB  " + \
                (f"{mentions:>6} mentions" if mentions is not None else "  own dir")
        try:
            p = write_session(tp, project_root, force=force, grow=push, dry_run=dry_run)
            if p:
                made.append(f"{label}  -> {os.path.basename(p)}")
            else:
                skipped.append(f"{label}  (already logged)")
        except Exception as e:
            skipped.append(f"{label}  (error: {e})")
    return made, skipped


def main():
    # CI and bot runs: a log written there is never committed, and an untracked one
    # would refuse the bot's own push.
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
        sys.exit(0)
    force = "--force" in sys.argv
    dry_run = "--dry-run" in sys.argv
    min_mentions = MIN_MENTIONS
    if "--min" in sys.argv:
        try:
            min_mentions = int(sys.argv[sys.argv.index("--min") + 1])
        except (IndexError, ValueError):
            pass

    if "--backfill" in sys.argv:
        project_root = project_root_for(os.getcwd())
        made, skipped = backfill(project_root, force=force, dry_run=dry_run,
                                 min_mentions=min_mentions, push="--push" in sys.argv)
        verb = "would write" if dry_run else "wrote"
        print(f"{project_root}/.claude-logs")
        print(f"threshold: a shared-directory transcript needs {min_mentions}+ mentions of the repo path\n")
        print(f"{verb} {len(made)}:")
        for m in made:
            print("  +", m)
        if skipped:
            print(f"\nskipped {len(skipped)}:")
            for s in skipped:
                print("  -", s)
        errors = [s for s in skipped if "(error:" in s]
        for s in errors:  # stderr, so the pre-push check can show it
            print(f"log-session: {s.strip()}", file=sys.stderr)
        sys.exit(1 if errors else 0)

    # hook mode: Claude Code pipes JSON on stdin
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    data = {}
    if raw.strip():
        try:
            data = json.loads(raw)
        except Exception:
            pass
    event = data.get("hook_event_name")
    cursor = "cursor_version" in data  # every Cursor hook payload carries it, and no other agent's does
    if cursor and CURSOR_TEXT.get(event) == "prompt":
        print('{"continue": true}', flush=True)  # Cursor's answer to a prompt hook: send it, whatever happens below
    if cursor and "--cursor" not in sys.argv:
        sys.exit(0)  # Cursor runs .claude/settings.json's hooks too: only .cursor/hooks.json's (--cursor) log, so nothing is kept twice
    prompt = data.get("prompt") if event == "UserPromptSubmit" and not cursor else None
    # data["cwd"] is the launch directory and is deliberately NOT used as the
    # output root; it is only a starting point for finding the repo.
    project_root = project_root_for(data.get("cwd"))
    try:
        tp = cursor_record(data, project_root) if cursor else data.get("transcript_path")
        if not tp or not (os.path.exists(tp) or prompt):
            sys.exit(0)  # nothing to log, exit quietly
        if cursor and CURSOR_TEXT.get(event) == "tool":
            # Kept in the journal only: the next reply or prompt writes the log. A rewrite here would
            # cost a full re-read on every tool call, and dirty the log between a commit and its push.
            sys.exit(0)
        write_session(tp, project_root, session_id=None if cursor else data.get("session_id"), force=True,
                      prompt=prompt, last_reply=data.get("last_assistant_message") if event == "Stop" and not cursor else None)
    except Exception as e:
        print(f"log-session: {e}", file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
