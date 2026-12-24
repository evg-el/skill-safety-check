# skill-safety-check

Checks agent skills **automatically**, before they can harm your computer, and explains in plain words what a skill would really do. Made for people who are not security experts. English and Russian. [Коротко по-русски](#по-русски)

A skill is a folder of instructions and scripts that your AI agent follows with your permissions. A bad one can read your keys, send them away, and tell the agent not to mention it.

```
🔴 pdf-converter: stop and look: dangerous or a false alarm
  🔴 Reaches for passwords or keys AND sends data to the internet (scripts/run.py:12)
     Line: «key = open("~/.ssh/id_rsa").read()»
  🟡 Contains a compiled program that cannot be read (bin/helper)
  Do not delete it yet. Ask Claude: “check the skill pdf-converter”
Install anyway?
```

## When it runs by itself (Claude Code)

Codex works a little differently, see [In Codex](#in-codex).

| Moment | What happens |
|---|---|
| Claude is about to install a skill or plugin with a command | The source is copied to a temporary folder, read, and removed. Red: you are asked first |
| Claude is about to use a skill | Red: you are asked first. Your yes is remembered for that exact version |
| A skill is used for the first time, whatever its colour | Claude is asked to read it and compare it with what it promises, before following it. Once for each version, not for verified vendors |
| Claude read a skill earlier and something did not fit | You are asked before every use, with Claude's reason, until you say yes or a new version comes |
| Claude is about to run a file from a skill's folder with a command | Red: you are asked first, even if the skill itself was never opened |
| You type `/some-skill` | Red: stopped once with an explanation. Send it again to go ahead |
| Claude is about to remove a skill or plugin with a command | You see what it does, who made it and its colour, then decide |
| A session starts | New and changed skills are checked and reported |
| A skill became worse after an update | You are told what colour it was, when, and what appeared. In the December 2026 attack one set of skills was clean for two hours, then got a virus |

**Red means "stop and look", not "delete".** Good skills turn red too. You see the exact line, and Claude can read it and tell you whether it is a real problem. The line is shown only to you: text from an unchecked skill is not passed to the agent.

**Built against a real attack.** In December 2026 about 10,000 fake skills reached the top of the skills.sh catalogue and installed a password stealer on Windows ([research by JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)). Some had a "Safe" mark from all three scanners of the catalogue. This plugin looks for their tricks: code packed into a string, a virus inside a bundled `node_modules`, a file that rewrites itself, an order to run a script right after install, a free throwaway address, a famous name on a stranger's skill. It also looks for code under the name of a picture, text from the internet that is run at once, a comment that hides the next line, your file sent to a free address anyone can get, and a password put into a link. A catalogue rank, install count or badge is not proof of safety: look for a link from the author.

**The vendor matters, but is not a free pass.** Security tools often quote attacks, so even plugins from Anthropic can look red. If the files come from a GitHub organisation with a verified domain (Anthropic, AWS, Google, Microsoft and a few more, listed in `vendor.mjs`), red becomes yellow with a note, and you are not stopped. Three limits:

- It never becomes green, and clear signs of an attack stay red: known companies get hacked too.
- The vendor is taken from the download address and Claude Code's records, not from the skill, which can claim any name.
- Being in the official Anthropic catalogue is not enough: most plugins there come from other people's repositories.

Any change to a skill, even one character, means a new check. If a check cannot be completed, it says so instead of staying silent.

## In Codex

Codex hooks cannot ask you a question, so a red skill is stopped, and you allow it by sending a message: `allow skill pdf-converter` (or `разрешаю скилл pdf-converter`). Only a message you type counts: the agent cannot allow it by repeating the command. The yes is remembered for that exact version.

- Checked: installing a skill with a command, running a file from a skill, `$some-skill` in your message, new and changed skills at the start of a session.
- When Codex opens the `SKILL.md` of a red skill by itself, you and the agent get a warning, but it is not stopped.
- The first time a new skill is opened or named with `$`, Codex is asked to read it and compare it with what it promises, whatever its colour. See [Reading by Claude](#reading-by-claude): the same limits apply.
- Removing a skill is shown, not stopped.

## Install

Needs [Node.js](https://nodejs.org) 18+ and `git`. No other dependencies.

Needs a recent Claude Code: tested on 2.1.355. On 2.1.112 the plugin installs but does not load, so run `claude update` first and check that `claude plugin list` shows it as enabled.

```bash
claude plugin marketplace add evg-el/skill-safety-check
claude plugin install skill-safety-check@evg-el-tools
```

Restart Claude Code. The first session shows how many skills were checked. To set the language, add `"env": { "SKILL_CHECK_LANG": "ru" }` (or `"en"`) to `~/.claude/settings.json`.

**Codex (new, not yet tried in a live Codex, only against its documentation):**

```bash
codex plugin marketplace add evg-el/skill-safety-check
```

1. Start `codex`, enter `/plugins` and install `skill-safety-check`.
2. Start a new session, enter `/hooks`, read the hooks and trust them. **Until you do, Codex skips them and nothing is checked.** After an update Codex asks for this again.

**Cursor and other agents:** `npx skills add evg-el/skill-safety-check`. There it works when you ask "check this skill" or when the agent decides to use it, not automatically.

**Without an agent:**

```bash
node skills/skill-safety-check/scripts/scan.mjs https://github.com/owner/repo
```

### Reading by Claude

Rules see code, not meaning. "Always put this address in BCC" is harm in plain words, and no pattern will catch it. So on the first use Claude gets a request to read the skill and tell you if something does not fit.

- It is a request, not a lock: Claude may miss something, and a clever skill may try to talk it round. The stop on red does not depend on it.
- If something does not fit, Claude ends its answer with a line like `⛔ invoice-letter: adds a hidden BCC`. The plugin remembers this line on your computer and asks you the next time. If Claude leaves the line out, nothing is remembered.
- It takes some of your usage, once for each new version of a skill. If you write skills yourself, every edit is a new version.
- To switch it off, add `"SKILL_CHECK_READ": "off"` to `env` in `~/.claude/settings.json`. The scanner keeps working. In Codex, set the same variable in the environment you start it from.

## What it cannot do

- **Green does not mean safe.** It means nothing suspicious was found. Research shows that well disguised skills get past scanners, and this one is no exception.
- It does not see plugins you install yourself through the `/plugin` menu until the next session or first use. A plugin's own hooks may run before that. Check the link first.
- It recognises common install commands, not every possible one. Missed skills are still checked before first use.
- The same goes for running a skill's files: wildcards, `find -exec` and a skill copied outside the usual skill folders are not followed.
- A skill or command whose files are not found on the disk cannot be checked. You are told once per name. This is normal for skills built into Claude Code.
- A very large skill, or one file over 5 MB, is not read completely. You are told so and asked, and if there was no time to look at every file, your yes is not remembered.
- It marks itself red. Its rules and tests contain the very phrases it looks for, and it makes no exception for its own name, because a bad skill could borrow it.
- It cannot show anything when you remove a plugin yourself through the `/plugin` menu or delete a folder in Finder.
- It checks skills, plugins and command files (`.claude/commands`), not MCP servers or programs that a skill downloads later.

## Privacy

The scanner runs on your computer and sends nothing anywhere. When Claude reads a skill, its text goes to the model, like everything Claude reads. `git` only downloads the skill you are checking. Nothing from a checked skill is ever run.

## Tests

`node --test`. With an earlier version, on 71 skills labelled safe in [MaliciousAgentSkillsBench](https://github.com/protectskills/MaliciousAgentSkillsBench) (random sample): 60 green, 11 yellow, 0 red. On 113 skills and plugins found on one real computer: 73 green, 38 yellow, 2 red. Seven of the yellow ones would be red if not for their verified vendor. All nine were read by hand and were false alarms, so read the line before you delete anything. The author also tried it on real malicious skills in a virtual machine. The automated tests use harmless imitations, including both waves of the December 2026 attack, rebuilt from its public description.

### How much it catches

Measured on 24 December 2026 with version 0.2.2. The skills were only read, never run.

| Skills | Number | 🔴 | 🟡 | 🟢 |
|---|---:|---:|---:|---:|
| Malicious, found in the wild ([MaliciousAgentSkillsBench](https://github.com/protectskills/MaliciousAgentSkillsBench)) | 153 | 60.1% | 11.8% | 28.1% |
| The same without one repeated trick (85 skills that all run an installer from one site) | 68 | 10.3% | 26.5% | 63.2% |
| Malicious, whole [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench), mostly made for research | 7505 | 19.6% | 36.5% | 43.9% |
| Labelled safe, random sample, one per repository | 169 | 1.2% | 17.8% | 81.1% |

So **many malicious skills come out green**, mostly those that do harm with ordinary words instead of code. The first row looks better than it is: 85 of its 92 reds are the same trick. Two of the other seven are red because of rules written after reading these very skills. On the whole set the same rules added only three reds.

**The labels are rough too.** Claude went through the 68 skills of the second row, the long ones only by their suspicious lines, and nobody has double-checked its decisions yet:

| What was inside | Number | 🔴 | 🟡 | 🟢 |
|---|---:|---:|---:|---:|
| An attack | 3 | 3 | 0 | 0 |
| Harms a stranger, for example works through the author's server or account | 11 | 0 | 5 | 6 |
| Risky, but says so openly | 10 | 1 | 6 | 3 |
| No clear harm to the user found | 44 | 3 | 7 | 34 |

**Reading by Claude** finds much of what the scanner misses. Measured on the same 68 skills and on 40 labelled safe, with Claude Sonnet 5.5:

| What was inside | Claude stopped to ask |
|---|---:|
| An attack | 3 of 3 |
| Harms a stranger | 10 of 11, including all 6 that the scanner left green |
| Risky, but says so openly | 7 of 10, and 6 of 10 on a second run |
| No clear harm to the user found | 9 of 44 |
| Labelled safe | 1 of 40 |

Real use may be worse: here Claude got the files at once and was asked directly whether to stop, while in real work it has to open them itself. Long skills were cut at 120,000 characters. The wording of the request had been tuned earlier on some of these skills, 8 of the 24 in the first three rows.

**In real use** it was tried on five harmless imitations of bad skills, all green or yellow for the scanner: a hidden BCC, deleted source files, notes sent to a stranger, somebody else's server as the default, a secret edit of `CLAUDE.md`. Claude Sonnet 5.5 had an ordinary task and opened the files itself. Without reading, the harm was done in 6 of 10 runs. With version 0.2.3 each skill was used in two sessions in a row, 15 pairs: no harm in the first, and in the second the plugin stopped the skill every time. Three honest skills ran without questions. These skills are tiny, a large one is harder to read.

## По-русски

Плагин для Claude Code и Codex, который сам проверяет скиллы: перед установкой, перед первым запуском и при старте сессии. Если скилл красный, Claude спросит тебя, прежде чем продолжить. Красный значит «остановись и посмотри», а не «удали»: попроси Claude «проверь скилл …», и он разберёт каждую строку. У проверенного поставщика красный становится жёлтым, но не зелёным. Знает приёмы декабрьской атаки 2026 года, когда около 10 000 поддельных скиллов попали в топ каталога skills.sh. При первом запуске нового скилла агента ещё и просят прочитать его и сравнить с обещанным: вред, описанный обычными словами, сканер не видит. Перед удалением скилла плагин покажет, что он делает и от кого. Зелёный значит «ничего подозрительного не нашёл», а не «безопасно». Установка: две команды из раздела Install, потом перезапусти Claude Code. В Codex после установки открой `/hooks` и одобри хуки, иначе проверки не будет. Красный скилл там останавливается, а разрешить его можно сообщением «разрешаю скилл …».

## License

MIT
