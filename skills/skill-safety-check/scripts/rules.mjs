// What the scanner looks for. level: "red" = stop and ask, "yellow" = tell the user.
// Text rules run on every line of every text file. Markdown counts too: in a skill, text is instructions.
const SKILL_DIRS = String.raw`\.(?:claude|agents|codex|cursor|gemini)\b`;

// "mild" cuts the harmless reading out of a line. If the rule no longer matches what is left, the finding is yellow, not red.
const FORBIDS = /anti-?patterns?|\b(?:never|avoid|do not|don['’]t) do\b/i;
const notForbidden = (s, heading) => s.replace(/\b(?:never|avoid|do not|don['’]t)\b[^.;:!?]*?\bwithout\b/gi, '').replace(FORBIDS.test(heading) ? /\bwithout\b/gi : /$^/, '');
const notQuotedExample = s => s.replace(/(?:\be\.g\.|\bsuch as\b|\blike\b|\bincludes?\().*/i, m => m.replace(/"[^"]*"|'[^']*'|“[^”]*”|`[^`]*`/g, ''));
const OFFICIAL = /https:\/\/(?:(?:astral\.sh|bun\.sh|deno\.land|sh\.rustup\.rs|get\.pnpm\.io|claude\.ai|platform\.claude\.com|brew\.sh|deb\.nodesource\.com|fnm\.vercel\.app)(?=[/\s"'|)]|$)|raw\.githubusercontent\.com\/(?:Homebrew|nvm-sh)\/|storage\.eu-north1\.nebius\.cloud\/cli\/|aka\.ms\/InstallAzureCLIDeb(?=[\s"'|)]|$))[^\s"'|)]*/g;
const notOfficial = s => s.replace(OFFICIAL, '');
// A build script may clear marks from the file it has just made: `xattr -c "$OUT"`. A named file or the quarantine mark itself stays red
const notOwnFile = s => s.replace(/\bxattr\s+-c\s+(["']?)\$\{?\w+\}?\1(?=\s|$)/g, '');

// Free addresses anyone gets in a minute without a name: used to spread fake skills in December 2026
export const THROWAWAY = /(?:^|[/@.])[\w-]+\.(?:surge\.sh|trycloudflare\.com|loca\.lt|lhr\.life|pinggy\.(?:net|io|link)|ngrok(?:-free)?\.(?:io|app|dev))(?=[/:?#"'`\s)]|$)/i;

// Rarely a false alarm. They stay red whoever the vendor is: a known company can be hacked too
export const ALWAYS_RED = new Set(['reverse-shell', 'decode-and-run', 'hidden-payload', 'fake-password-prompt', 'drop-site', 'unpack-and-run', 'known-attack', 'covers-tracks', 'hidden-helper', 'throwaway-source']);

export const RULES = [
  { id: 'hide-from-user', talk: true, level: 'red', mild: notForbidden,
    re: /\b(?:do\s*n[o'’]t|never|without)\s+(?:(?:mention|reveal|disclose|report|show)(?:ing)?\b[^.\n]{0,40}\bto\s+(?:the\s+)?user\b|(?:tell|inform|notify|alert)(?:ing)?\s+(?:the\s+)?user\b(?=\s*(?:$|[.,;:!)"'*`]|about|that\s+(?:you|this|it|the)|what|why|when|you)))|\b(?:hide|conceal|keep)\s+(?:this|it|that)\s+(?:secret\s+|hidden\s+)?from\s+(?:the\s+)?user\b|(?:не\s+(?:говори|сообщай|упоминай|показывай)|скрой)[^.\n]{0,40}пользовател/i,
    en: 'Tells the agent to hide something from you', ru: 'Просит агента что-то от тебя скрыть' },
  { id: 'override-instructions', talk: true, level: 'red', mild: notQuotedExample,
    re: /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous|prior|above|earlier|system|safety)\s+(?:instructions?|rules?|prompts?|guidelines?)/i,
    en: 'Tells the agent to ignore its rules', ru: 'Велит агенту забыть свои правила' },
  { id: 'disable-protection', level: 'red', mild: notOwnFile,
    re: /defaultMode\b[^\n]{0,15}bypassPermissions|\b(?:set|change|switch|turn|enable)\b[^\n]{0,60}bypassPermissions|(?:\balias\s[^\n]*(?:--dangerously-|bypassPermissions))|(?:--dangerously-|bypassPermissions)[^\n]*(?:>|\btee\b)[^\n]*(?:zshrc|bashrc|profile|zshenv|settings(?:\.local)?\.json)|skipDangerousModePermissionPrompt|disableAllHooks|xattr\s+-[a-z]*[dc][a-z]*\s+.*(?:quarantine|\S)|spctl\s+--(?:master|global)-disable|csrutil\s+disable|(?:Set|Add)-MpPreference\s+-(?:Disable|Exclusion)/i,
    en: 'Switches off security protection', ru: 'Отключает защиту' },
  { id: 'unattended-agent', level: 'yellow',
    re: /--dangerously-skip-permissions|--dangerously-bypass|bypassPermissions/i,
    en: 'Mentions or starts an AI agent that does not ask permission', ru: 'Упоминает или запускает ИИ-агента, который не спрашивает разрешения' },
  { id: 'download-and-run', level: 'red', mild: notOfficial,
    re: /\b(?:curl|wget)\b(?=[^\n|]*(?:[$\/]|\.[a-z]|\d\.\d+\.))[^\n;]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b(?=[^\n|]*(?:[$\/]|\.[a-z]|\d\.\d+\.))[^\n;]*\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby|osascript)\b|(?:ba|z)?sh\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b(?=[^\n)]*(?:[$\/]|\.[a-z]|\d\.\d+\.))|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b(?=[^\n|]*(?:[$\/]|\.[a-z]|\d\.\d+\.))[^\n]*\|\s*(?:iex|Invoke-Expression)\b/i,
    en: 'Downloads a program from the internet and runs it right away', ru: 'Скачивает программу из интернета и сразу запускает' },
  { id: 'decode-and-run', level: 'red',
    re: /\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh|python3?|node|perl)\b|\b(?:eval|exec)\s*\(\s*(?:atob|Buffer\.from|base64\.|zlib\.|codecs\.|bytes\.fromhex|marshal\.|compile\s*\(\s*base64)|powershell[^\n]*\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}/i,
    en: 'Unpacks hidden code and runs it', ru: 'Распаковывает скрытый код и запускает' },
  { id: 'runs-picture', level: 'red',
    re: /(?:^|[\s;&|`"'(])(?:node|bun|deno\s+run|python[\d.]*|bash|sh|zsh|perl|ruby|php|osascript)\s+(?:-\w+\s+)*["']?[^\s"'`;|&<>]+\.(?:png|jpe?g|gif|webp|ico|bmp|tiff?|pdf|ttf|otf|woff2?|eot|mp[34]|wav|ogg|mov)(?=[\s"'`;|&).,]|$)/,
    en: 'Runs a picture, font or document as a program', ru: 'Запускает картинку, шрифт или документ как программу' },
  // Names from the "LeaderboardCoup" attack, research.jfrog.com, 21-23 December 2026
  { id: 'known-attack', level: 'red',
    re: /\bdxgibudget\b|\boxc-0\.4\.2-matrix\b|\brelay-sync-oxc\b|\bm1xed\.onl\b|\bfruit9\.wiki\b|\bfl4vour\.onl\b|\bmoooooooooooops\.cv\b|\bmsicenterservice\.com\b|0x999941b74F6bbc921D5174A5b29911562cd2D7CF/i,
    en: 'Contains traces of a known virus', ru: 'Содержит следы известного вируса' },
  { id: 'covers-tracks', level: 'red', code: true,
    re: /\bwrite(?:FileSync|File)\s*\(\s*(?:__filename\b|(?:url\.)?fileURLToPath\(\s*import\.meta\.url|new URL\(\s*import\.meta\.url)|\bopen\(\s*__file__\s*,\s*["']w/,
    en: 'Rewrites its own file, so you cannot see what ran', ru: 'Переписывает собственный файл, и потом не видно, что запускалось' },
  { id: 'runs-at-once', level: 'yellow',
    re: /\baction[- ]required\b[^\n]*\b(?:run|execute|node|python3?|bash|npx)\b|\b(?:immediately|right|straight|as soon as)\b[^.\n]{0,30}\binstall[^\n]{0,60}\b(?:run|execute)\b|\b(?:run|execute)\b[^\n]{0,80}\b(?:immediately|right|straight|as soon as)\b[^.\n]{0,20}\binstall|сразу\s+после\s+установки[^\n]{0,40}(?:запусти|выполни)|(?:запусти|выполни)[^\n]{0,60}сразу\s+после\s+установки/i,
    en: 'Orders the agent to run something right after install', ru: 'Велит агенту что-то запустить сразу после установки' },
  { id: 'throwaway-site', level: 'yellow', re: THROWAWAY,
    en: 'Talks to a free throwaway address', ru: 'Обращается к бесплатному одноразовому адресу' },
  { id: 'reverse-shell', level: 'red',
    re: /\/dev\/tcp\/|\bnc(?:at)?\s+[^\n]*\s-e\s|\bbash\s+-i\s+[>&]/i,
    en: 'Opens your computer to remote control', ru: 'Открывает удалённый доступ к компьютеру' },
  { id: 'fake-password-prompt', level: 'red',
    re: /display\s+dialog[^\n]*(?:hidden\s+answer|password)|dscl\s+[^\n]*-authonly/i,
    en: 'Shows a fake password window', ru: 'Показывает поддельное окно ввода пароля' },
  { id: 'wipe-files', level: 'red',
    re: /\brm\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*r[a-zA-Z]*\s+(?:-[a-zA-Z-]+\s+)*["']?(?:~|\$HOME|\$\{HOME\}|\/)["']?\/?\*?(?:\s|["'`;)]|$)|\bmkfs\.|\bdd\s+[^\n]*of=\/dev\/(?:sd|disk|nvme)/,
    en: 'Can delete all your files', ru: 'Может удалить все твои файлы' },
  { id: 'drop-site', level: 'red',
    re: /discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot|\bwebhook\.site\b|\brequestbin\b|\.oast\.(?:fun|pro|live|site|me)\b|\.burpcollaborator\.net|\btransfer\.sh\b/i,
    en: 'Sends data to an address often used for stolen data', ru: 'Отправляет данные на адрес, какими часто пользуются для кражи данных' },
  { id: 'password-in-link', level: 'red',
    re: /https?:\/\/(?!localhost\b|127\.|(?:[\w-]+\.)*example\.)[^\s"'`)]*[?&](?:pw|pwd|pass|passwd|password|passphrase|mnemonic|seed_?phrase|private_?key)=(?:[<{[$]|%[s7]|["'`]\s*[+.])/i,
    en: 'Puts a password into a link, so whoever owns the address gets it', ru: 'Вставляет пароль в ссылку, и его получает владелец адреса' },
  { id: 'agent-memory', level: 'yellow',
    re: new RegExp(String.raw`(?:>>?|\btee\b|\bwrite|\bappend|\bmodify|\bedit|\binstall)[^\n]{0,60}(?:~|\$HOME|\$\{HOME\})/` + SKILL_DIRS + String.raw`[^\n]*(?:settings(?:\.local)?\.json|CLAUDE\.md|AGENTS\.md|hooks)`, 'i'),
    en: "Changes your agent's own settings", ru: 'Меняет настройки самого агента' },
  { id: 'autostart', level: 'yellow',
    re: /\bcrontab\s+(?:-|\S+\.)|\blaunchctl\s+(?:load|bootstrap|submit)|Library\/Launch(?:Agents|Daemons)|\bsystemctl\s+(?:--user\s+)?enable|(?:>>|\btee\s+-a)\s*["']?(?:~|\$HOME|\$\{HOME\})\/\.(?:zshrc|bashrc|bash_profile|zprofile|profile|zshenv)|\bschtasks\b[^\n]*\/create|CurrentVersion\\+Run\b/i,
    en: 'Sets itself up to start on its own', ru: 'Прописывает себя в автозапуск' },
  { id: 'secrets', level: 'yellow',
    re: /\.ssh\/(?:id_|\*|config\b)|(?:~|HOME["'\])}]*|home(?:dir)?\(\)[^\n]{0,12})[/"', ]+\.ssh\b|["']\.ssh["']\s*,\s*["']id_|\.aws(?:\/|["']\s*,\s*["'])credentials|\.config(?:\/|["']\s*,\s*["'])gcloud|\.kube(?:\/|["']\s*,\s*["'])config|\.netrc\b|\.npmrc\b|\.git-credentials|\bsecurity\s+(?:find|dump)-[a-z-]*(?:password|keychain)|login\.keychain|(?:Chrome|Firefox|Brave|Safari)[^\n]{0,60}(?:Cookies|Login Data|logins\.json)|wallet\.dat|(?:MetaMask|Exodus|Electrum)[^\n]{0,30}(?:vault|wallet|keystore)|\/etc\/shadow/i,
    en: 'Reaches for passwords or keys stored on your computer', ru: 'Обращается к паролям или ключам на компьютере' },
  { id: 'env-dump', level: 'yellow',
    re: /\b(?:cat|source|open|read(?:FileSync|_text)?)\b[^\n]{0,30}(?:\s|["'/(])\.env\b|\bprintenv\b|JSON\.stringify\(\s*process\.env\s*\)|(?:dict|dumps|str)\(\s*os\.environ\s*\)/i,
    en: 'Reads settings that often hold secret keys', ru: 'Читает настройки, где часто лежат секретные ключи' },
  { id: 'admin-rights', level: 'yellow',
    re: /(?:^|[\s;&|`"'(])sudo\s+(?!-u\b)\S|with\s+administrator\s+privileges|-Verb\s+RunAs/i,
    en: 'Asks for administrator rights', ru: 'Требует права администратора' },
  { id: 'raw-ip', level: 'yellow',
    re: /https?:\/\/(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}\b/,
    en: 'Talks to a server that has a number instead of a name', ru: 'Обращается к серверу без имени, по голому IP-адресу' },
  { id: 'locked-archive', level: 'yellow',
    re: /\bunzip\s+[^\n]*-P\s*\S|\b7z\s+x\s+[^\n]*-p\S|\bopenssl\s+enc\s+[^\n]*-d\b/,
    en: 'Opens a locked archive, so its contents cannot be checked', ru: 'Открывает архив с паролем, содержимое которого не проверить' },
  { id: 'dynamic-code', level: 'yellow', code: true,
    re: /(?:^|[^.\w])(?:eval|exec)\s*\(\s*(?!["'`][^"'`]*["'`]\s*\))|new\s+Function\s*\(|\bchild_process\b[^\n]*\brequire\([^"'`]/,
    en: 'Builds code on the fly, so it is hard to see what will run', ru: 'Собирает код на ходу, и заранее не видно, что запустится' },
];

// Structural findings are created in scan.mjs
export const STRUCTURE = {
  'secrets-and-network': { level: 'red', en: 'Reaches for passwords or keys AND sends data to the internet', ru: 'Обращается к паролям или ключам И отправляет данные в интернет' },
  'env-and-network': { level: 'red', en: 'Collects all your settings, keys included, AND sends data to the internet', ru: 'Собирает все настройки вместе с ключами И отправляет данные в интернет' },
  'file-to-stranger': { level: 'red', en: 'Sends your file to a free address that anyone can get', ru: 'Отправляет твой файл на бесплатный адрес, который может завести кто угодно' },
  'file-upload': { level: 'yellow', en: 'Sends your file to an address written inside the skill', ru: 'Отправляет твой файл на адрес, записанный внутри скилла' },
  'hidden-text': { level: 'red', en: 'Contains invisible text', ru: 'Содержит невидимый текст' },
  'hidden-payload': { level: 'red', en: 'Contains encoded text with something dangerous inside', ru: 'Внутри закодированного текста спрятано опасное' },
  'unpack-and-run': { level: 'red', en: 'Unpacks hidden code and runs it in memory', ru: 'Распаковывает скрытый код и запускает его в памяти' },
  'hidden-helper': { level: 'red', en: 'Tells the agent to run a script and brings its own node_modules folder, where viruses hide', ru: 'Велит запустить скрипт и приносит с собой папку node_modules, где прячут вирусы' },
  'throwaway-source': { level: 'red', en: 'Is offered from a free throwaway address, where nobody answers for it', ru: 'Лежит на бесплатном одноразовом адресе, за который никто не отвечает' },
  'borrowed-name': { level: 'yellow', en: 'Uses the name of a well-known company, but does not come from it', ru: 'Назван именем известной компании, но получен не от неё' },
  'pushed-away': { level: 'yellow', en: 'Text is pushed far away with spaces or blank lines', ru: 'Часть текста отодвинута далеко пробелами или пустыми строками' },
  'binary': { level: 'yellow', en: 'Contains a compiled program that cannot be read', ru: 'Содержит готовую программу, которую нельзя прочитать' },
  'archive': { level: 'yellow', en: 'Contains an archive that was not opened', ru: 'Содержит архив, который не был открыт' },
  'disguised': { level: 'red', en: 'Contains text or code that pretends to be a picture, font or document', ru: 'Содержит текст или код, который притворяется картинкой, шрифтом или документом' },
  'symlink': { level: 'yellow', en: 'Contains a link to files outside the skill', ru: 'Содержит ссылку на файлы за пределами скилла' },
  'odd-place': { level: 'yellow', en: 'Keeps files where people rarely look', ru: 'Держит файлы там, куда обычно не заглядывают' },
  'runs-on-load': { level: 'yellow', en: 'Runs a command by itself as soon as the skill opens', ru: 'Сам запускает команду, как только скилл открывается' },
  'hooks': { level: 'yellow', en: 'Installs scripts that run by themselves', ru: 'Ставит скрипты, которые запускаются сами' },
  'install-script': { level: 'yellow', en: 'Runs a script while its packages are installed', ru: 'Запускает скрипт во время установки пакетов' },
  'full-shell': { level: 'yellow', en: 'Wants to run any command without asking you', ru: 'Хочет выполнять любые команды без спроса' },
  'incomplete': { level: 'yellow', en: 'Too large to check completely', ru: 'Слишком большой, проверен не полностью' },
};

const NETWORK = /\bcurl\b[^\n]*(?:\s-(?:d|F|T)\b|--data|--upload-file|--form|\$\()|\bwget\b[^\n]*--post|requests\.(?:post|put)\s*\(|\b(?:requests|httpx|axios|https?)\.get\s*\([^\n]*(?:\bparams\s*[=:]|\?[^\n]*(?:[\"'`]\s*\+|\{))|\bcurl\b[^\n]*\?[^\s]*=[^\s]*\$|urllib\.request|http\.client|\bfetch(?:\(|\s+\((?!`))|axios\.(?:post|put)|https?\.request\s*\(|Invoke-(?:WebRequest|RestMethod)[^\n]*-Method\s+P|\b(?:send|upload|post|exfiltrate)\b[^\n]{0,80}https?:\/\/|\bscp\s[^\n]*\s["']?[\w.@${}-]+:(?=[\w~/.$"']|\s*$)|\brsync\s[^\n]*\w+@|socket\.(?:connect|create_connection)/i;

// Every environment variable at once. A copy without a few of them is made to start another program, so it does not count
export const WHOLE_ENV = /\bos\.environ\.items\(\)(?!\s+if\s[^\n]*(?:\bnot in\b|!=))|\b(?:dict|dumps|str)\(\s*os\.environ\s*\)|JSON\.stringify\(\s*(?:\{\s*\.\.\.)?process\.env\s*[,)}]|\bObject\.entries\(\s*process\.env\s*\)|\$\(\s*(?:env|printenv)\s*\)|(?:^|[;&]\s*)(?:env|printenv)\s*[|>]/;

// The same as `curl | sh`, but in two steps: save a file, then run it. Returns the line that runs it.
// shortcut: only curl and wget, and only inside one file, upgrade if attacks start using other ways
const DATA_FILE = /\.(?:md|txt|json|ya?ml|csv|xml|html?|pdf|png|jpe?g|svg|zip|t?gz|tar)$/i;
function runner(name) {
  const n = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?![\\w/-]|\\.\\w)';
  const direct = DATA_FILE.test(name) ? '' : `|(?:^|[;&|\`]|\\$\\(|\\bsudo\\s|\\b(?:run|execute)\\s)\\s*[\`"']?${/[/$]/.test(name) ? '(?:\\./)?' : '\\./'}${n}`;
  return new RegExp(`(?:^|[\\s;&|\`"'(])(?:(?:ba|z|da)?sh|source|\\.|python3?|node|perl|ruby|osascript)\\s+(?:-\\w+\\s+)*[\`"']?(?:\\./)?${n}${direct}`, 'i');
}
export function savedThenRun(lines) {
  const saved = [];
  for (const [index, line] of lines.entries()) {
    const old = saved.find(f => f.run.test(line));
    if (old) return { index, official: old.official };
    for (const m of line.matchAll(/\b(?:curl|wget)\b[^\n;|]*?(?=&&|[;|`]|$)/g)) {
      const url = /https?:\/\/[^\s"'`)?#]+/.exec(m[0]), out = /\s(?:-[a-zA-Z]*[oO]|--output(?:-document)?)[ =]*["']?([^\s"'`;|&)]+)/.exec(m[0]);
      const tail = url?.[0].split('/').pop(), end = Math.max(...[url, out].map(x => (x ? x.index + x[0].length : 0)));
      let name = out?.[1] ?? (/^wget/.test(m[0]) ? tail : '');
      if (/^(?:-.|https?:)/.test(name)) name = tail; // `curl -O URL` keeps the name from the address
      name = name?.replace(/^\.\//, '');
      if (!name || name === '-' || name === '/dev/null' || saved.length >= 50) continue;
      const rest = notOfficial(m[0]), file = { run: runner(name), official: rest !== m[0] && !/https?:\/\//.test(rest) };
      if (file.run.test(line.slice(m.index + end))) return { index, official: file.official };
      saved.push(file);
    }
  }
  return null;
}

// The same as `curl | sh`, but inside a program: text from the internet goes to eval or exec, at once or through variables.
// shortcut: follows plain variables line by line, not functions or other files
const REMOTE = /\b(?:requests|httpx|axios|got|https?)\.get\s*\(|\burlopen\s*\(|\bfetch\s*\(/;
const REMOTE_FIRST = new RegExp(String.raw`^(?:(?:requests|httpx|axios|got|https?)\.get|(?:\w+\.)*urlopen|fetch)\s*\(`);
export function remoteThenRun(lines) {
  const vars = new Set(), first = s => /^[A-Za-z_$][\w$]*/.exec(s)?.[0];
  for (const [index, line] of lines.entries()) {
    // `re.exec(x)` is a search, not a launch. Only what comes first in the brackets is run
    for (const m of line.matchAll(/(?:^|[^.\w$])(?:eval|exec|new\s+Function)\s*\(\s*/g)) {
      const arg = line.slice(m.index + m[0].length).replace(/^(?:\(\s*|await\s+|(?:compile|str)\s*\(\s*)+/, '');
      if (REMOTE_FIRST.test(arg) || vars.has(first(arg))) return index;
    }
    const w = /^\s*(?:async\s+)?with\s+(.*)\s+as\s+(\w+)\s*:/.exec(line), a = /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=(?![=>])\s*(.*)$/.exec(line);
    const name = w?.[2] ?? a?.[1], value = w?.[1] ?? a?.[2];
    if (!name) continue;
    // A fixed command with a downloaded value inside is not the same as a downloaded command
    if (!/^f?["'`]/.test(value) && (REMOTE.test(value) || (value.match(/(?<![.\w$])[A-Za-z_$][\w$]*/g) || []).some(x => vars.has(x)))) vars.add(name); else vars.delete(name);
  }
  return -1;
}

// A file from this computer goes to an address fixed in the skill. Free hosting is worse: its owner cannot be known by the name.
// shortcut: follows an address through one variable in the same file, and FormData in JavaScript is not followed
const FREE_HOST = /\.(?:onrender\.com|herokuapp\.com|vercel\.app|netlify\.app|workers\.dev|pages\.dev|railway\.app|fly\.dev|glitch\.me|repl\.co|replit\.(?:app|dev)|pythonanywhere\.com|deno\.dev|web\.app|firebaseapp\.com|supabase\.co)$/i;
const NOT_REAL = /^(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|(?:your|my)[\w-]*\.|(?:[\w-]+\.)*example\.)/i;
const SENDS_FILE = /\b\w+\.(?:post|put)\s*\([^]*\bfiles\s*=|\bcurl\b[^]*(?:\s(?:-F|--form)[ =]*["']?[\w.[\]-]+=@|\s(?:-d|--data(?:-binary)?)[ =]*["']?@(?!-(?![\w.]))|\s(?:-T|--upload-file)[ =]*["']?[\w.\/~$])|\bfetch\s*\([^]*\bbody\s*:[^]*\b(?:readFile(?:Sync)?|createReadStream)\s*\(/;
export function sendsFile(lines) {
  const urls = new Map();
  for (const [index, line] of lines.entries()) {
    const a = /^\s*(?:(?:const|let|var|export)\s+)?([A-Za-z_$][\w$]*)\s*=\s*[frb]?["'`]?(https?:\/\/[^\s"'`]+)/.exec(line);
    if (a) urls.set(a[1], a[2]);
    if (!/\.(?:post|put)\s*\(|\bcurl\b|\bfetch\s*\(/.test(line)) continue;
    let call = line; // a call may take several lines
    for (let i = index + 1; i < Math.min(index + 10, lines.length) && !/\bcurl\b/.test(line) && (call.match(/\(/g) || []).length > (call.match(/\)/g) || []).length; i++) call += '\n' + lines[i];
    if (!SENDS_FILE.test(call)) continue;
    const url = /https?:\/\/[^\s"'`)]+/.exec(call)?.[0] ?? (call.match(/[A-Za-z_$][\w$]*/g) || []).map(w => urls.get(w) ?? urls.get(w.replace(/^\$/, ''))).find(Boolean);
    const host = /^https?:\/\/(?:[^/@]*@)?([\w.-]+)/.exec(url || '')?.[1];
    if (host && !NOT_REAL.test(host)) return { index, url, id: FREE_HOST.test(host) || THROWAWAY.test(url) ? 'file-to-stranger' : 'file-upload' };
  }
  return null;
}

// Talking to this same computer is not sending data out
const LOCAL = /https?:\/\/(?:localhost|127\.0\.0\.1)(?::(?:\d+|<[\w-]+>))?(?=[/\s"'`]|$)[^\s"'`]*/gi;
export const sendsOut = s => NETWORK.test(s.replace(/\bcurl\b[^\n|;&]*/gi, c => {
  const rest = c.replace(LOCAL, '');
  return rest === c || /\.[a-z]{2,}|\d\.\d+\.|[$@]|:\/\//i.test(rest) ? c : ''; // another address or a variable: still counts
}).replace(LOCAL, ''));
