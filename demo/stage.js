// The README recording: run on the wall's own page (DevTools console, or a browser driver), it
// plays a title card, a terminal and a pointer over the real wall, then clicks through it.
// Nothing here is part of the product: the wall underneath is the one `harnesswatch` serves, on
// the made-up harness of `demo/harness.py`.
//
//   1. python3 demo/harness.py make <dir>
//   2. HOME=<dir>/home harnesswatch --harness <dir>/home/work/acme --no-open
//   3. python3 demo/harness.py live <dir> 8 --after-choice     (waits for the click in step 4)
//   4. open the page, start a recording, evaluate this file, then `__stage.play()`
//
// `__stage.done` turns true when the film is over; `__stage.marks` holds the scene times in ms.
(() => {
  if (window.__stage) return 'ready';
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const make = (tag, cls, html) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html != null) e.innerHTML = html;
    return e;
  };
  const RED = 'rgba(255,45,85,.9)', CYAN = 'rgba(0,229,255,.9)';

  document.head.append(make('style', '', `
    .hw-card, .hw-term { position: fixed; inset: 0; z-index: 1000; display: grid; place-items: center; align-content: center; background: #121212; }
    .hw-word { position: relative; font: 700 92px/1 var(--sans); letter-spacing: -0.045em; color: #f0f0f0; }
    .hw-word::before, .hw-word::after { content: attr(data-text); position: absolute; inset: 0; }
    .hw-word::before { color: ${RED}; mix-blend-mode: screen; animation: hw-a 1.1s steps(1) infinite; }
    .hw-word::after { color: ${CYAN}; mix-blend-mode: screen; animation: hw-b 0.9s steps(1) infinite; }
    @keyframes hw-a { 0%, 100% { clip-path: inset(0 0 100% 0); transform: none; } 8% { clip-path: inset(12% 0 58% 0); transform: translate(-7px, 1px); }
      16% { clip-path: inset(64% 0 8% 0); transform: translate(6px, -1px); } 24% { clip-path: inset(0 0 100% 0); } 58% { clip-path: inset(38% 0 30% 0); transform: translate(-10px, 0); } 66% { clip-path: inset(0 0 100% 0); } }
    @keyframes hw-b { 0%, 100% { clip-path: inset(0 0 100% 0); transform: none; } 10% { clip-path: inset(48% 0 22% 0); transform: translate(8px, 0); }
      20% { clip-path: inset(6% 0 76% 0); transform: translate(-5px, 1px); } 30% { clip-path: inset(0 0 100% 0); } 70% { clip-path: inset(72% 0 4% 0); transform: translate(11px, -1px); } 80% { clip-path: inset(0 0 100% 0); } }
    .hw-sub { margin-top: 22px; font: 15px/1 var(--mono); letter-spacing: .02em; color: #8a8a8a; }
    .hw-win { width: 800px; border: 1px solid #2c2c2c; border-radius: 10px; background: #161616; box-shadow: 0 30px 90px rgba(0,0,0,.55); overflow: hidden; }
    .hw-bar { display: flex; align-items: center; gap: 7px; padding: 12px 14px; border-bottom: 1px solid #272727; font: 12px/1 var(--mono); color: #8a8a8a; }
    .hw-bar i { width: 11px; height: 11px; border-radius: 50%; border: 1px solid #505050; }
    .hw-bar span { margin: 0 auto; transform: translateX(-27px); }
    .hw-out { min-height: 262px; padding: 18px 22px 22px; font: 14px/1.8 var(--mono); color: #cdcdcd; white-space: pre-wrap; }
    .hw-out .p { color: #8a8a8a; } .hw-out b { color: #f0f0f0; font-weight: 500; } .hw-out .d { color: #8a8a8a; }
    .hw-caret { display: inline-block; width: 8px; height: 17px; background: #f0f0f0; vertical-align: -3px; animation: hw-blink 1s steps(1) infinite; }
    @keyframes hw-blink { 50% { opacity: 0; } }
    .hw-cap { position: fixed; left: 50%; bottom: 20px; z-index: 1001; transform: translateX(-50%); padding: 10px 18px; border-radius: 999px; background: #f0f0f0; color: #121212;
      font: 500 15px/1 var(--sans); white-space: nowrap; box-shadow: 0 8px 28px rgba(0,0,0,.5); transition: opacity .25s; }
    .hw-cap b { margin-right: 10px; font: 12px/1 var(--mono); opacity: .5; }
    .hw-cur { position: fixed; left: 0; top: 0; z-index: 1002; width: 24px; height: 24px; pointer-events: none; opacity: 0; transition: transform .85s cubic-bezier(.3,.1,.2,1), opacity .3s; }
    .hw-ring { position: fixed; z-index: 1002; width: 14px; height: 14px; margin: -7px 0 0 -7px; border: 2px solid #f0f0f0; border-radius: 50%; pointer-events: none; animation: hw-ring .5s ease-out forwards; }
    @keyframes hw-ring { to { transform: scale(4.2); opacity: 0; } }
    .hw-gl { position: fixed; inset: 0; z-index: 1003; overflow: hidden; pointer-events: none; }
    .hw-gl i { position: absolute; left: 0; width: 100%; }
    .hw-gl .inv { backdrop-filter: invert(1) hue-rotate(160deg); }
    .hw-gl .r { background: ${RED}; opacity: .28; mix-blend-mode: screen; }
    .hw-gl .c { background: ${CYAN}; opacity: .24; mix-blend-mode: screen; }
  `));

  const layer = make('div', 'hw-gl');
  const cap = make('div', 'hw-cap');
  cap.style.opacity = 0;
  const cur = make('div', 'hw-cur', '<svg viewBox="0 0 24 24"><path d="M5 2.5v17l4.6-4.3 2.9 6.6 2.7-1.2-2.9-6.5H19z" fill="#f0f0f0" stroke="#121212" stroke-width="1.4" stroke-linejoin="round"/></svg>');
  const card = make('div', 'hw-card', '<div class="hw-word" data-text="harnesswatch">harnesswatch</div><div class="hw-sub">is your agent harness working?</div>');
  document.body.append(card, cap, cur, layer);

  const t0 = performance.now();
  const marks = [];
  const mark = (name) => marks.push([name, Math.round(performance.now() - t0)]);

  // A burst of glitch over what is on screen: the parts jump sideways with red and cyan ghosts,
  // and a few bars of the picture invert.
  async function burst(parts, ms = 420, force = 1) {
    const end = performance.now() + ms;
    while (performance.now() < end) {
      for (const p of parts) {
        const dx = (Math.random() * 2 - 1) * 16 * force, ghost = (2 + Math.random() * 6) * force;
        p.style.transform = `translate(${dx}px, ${(Math.random() * 2 - 1) * 2}px) skewX(${(Math.random() * 2 - 1) * 1.4 * force}deg)`;
        p.style.filter = `drop-shadow(${ghost}px 0 ${RED}) drop-shadow(${-ghost}px 0 ${CYAN})`;
      }
      layer.replaceChildren(...Array.from({ length: 3 + Math.floor(Math.random() * 5) }, () => {
        const bar = make('i', Math.random() < 0.5 ? 'inv' : Math.random() < 0.5 ? 'r' : 'c');
        bar.style.top = `${Math.random() * 100}%`;
        bar.style.height = `${3 + Math.random() * 44 * force}px`;
        return bar;
      }));
      await sleep(55);
    }
    layer.replaceChildren();
    for (const p of parts) p.style.transform = p.style.filter = '';
  }

  function say(n, text) {
    cap.style.opacity = 0;
    setTimeout(() => { cap.innerHTML = `<b>${n}</b>${text}`; cap.style.opacity = 1; }, 180);
  }

  async function point(target, dx = 0.5, dy = 0.5) {
    const r = target.getBoundingClientRect();
    const x = r.left + r.width * dx, y = r.top + r.height * dy;
    cur.style.opacity = 1;
    cur.style.transform = `translate(${x - 5}px, ${y - 3}px)`;
    await sleep(950);
    return [x, y];
  }

  async function click(target, dx, dy) {
    const [x, y] = await point(target, dx, dy);
    const ring = make('div', 'hw-ring');
    ring.style.left = `${x}px`;
    ring.style.top = `${y}px`;
    document.body.append(ring);
    setTimeout(() => ring.remove(), 600);
    await sleep(160);
    target.click();
  }

  const until = async (find, ms) => {
    for (const end = performance.now() + ms; performance.now() < end; await sleep(120)) {
      const found = find();
      if (found) return found;
    }
    return null;
  };

  async function terminal() {
    const term = make('div', 'hw-term', '<div class="hw-win"><div class="hw-bar"><i></i><i></i><i></i><span>~/work/acme</span></div><div class="hw-out"></div></div>');
    document.body.append(term);
    card.remove();
    const out = term.querySelector('.hw-out');
    const caret = '<span class="hw-caret"></span>';
    const prompt = '<span class="p">~/work/acme ❯</span> ';
    out.innerHTML = prompt + caret;
    burst([term.querySelector('.hw-win')], 300);
    await sleep(500);
    let typed = '';
    for (const ch of 'npx harnesswatch') {
      typed += ch;
      out.innerHTML = `${prompt}<b>${typed}</b>${caret}`;
      await sleep(55 + Math.random() * 60);
    }
    await sleep(450);
    let text = `${prompt}<b>${typed}</b>\n`;
    // What a first run prints, with the home dir as a reader would see their own.
    const lines = [
      [500, 'harnesswatch init · /Users/you/work/acme'],
      [200, '<span class="d">verify     found: make verify, npm run verify, pnpm verify</span>'],
      [160, '<span class="d">wrote /Users/you/work/acme/harnesswatch.toml</span>'],
      [420, '<b>harnesswatch watch · http://127.0.0.1:4377/</b>'],
      [200, '<span class="d">Ctrl-C stops it.</span>'],
    ];
    for (const [wait, line] of lines) {
      await sleep(wait);
      text += `${line}\n`;
      out.innerHTML = text + caret;
    }
    await sleep(800);
    return term;
  }

  async function play() {
    const app = document.getElementById('app');
    mark('title');
    await sleep(1200);
    await burst([card.firstChild], 380, 1.6);

    mark('terminal');
    say(1, 'Run it in the folder your harness lives in');
    const term = await terminal();
    await burst([term.querySelector('.hw-win')], 380, 1.4);
    term.remove();

    mark('harness');
    burst([app], 260, 0.7);
    say(2, 'Tick the parts that make up your harness');
    cur.style.transform = 'translate(760px, 500px)';
    await sleep(1100);
    await click(document.querySelector('#setup .go'));

    mark('live');
    say(3, 'Watch your agents work, live');
    await sleep(500);
    cur.style.opacity = 0;
    const broken = await until(() => document.querySelector('#findings .fnd.warn .fh'), 30000);

    mark('finding');
    if (broken) {
      say(4, 'A broken rule shows up the moment it happens');
      await burst([document.getElementById('side'), document.getElementById('checks')], 520, 1.2);
      await click(broken, 0.3, 0.4);
      await sleep(2900);
    }

    mark('history');
    say(5, 'Every past session gets the same checks');
    await click(document.querySelector('.seg [data-mode="past"]'));
    burst([app], 240, 0.6);
    await sleep(3400);

    mark('end');
    cap.style.opacity = 0;
    cur.style.opacity = 0;
    const last = make('div', 'hw-card', '<div class="hw-word" data-text="npx harnesswatch">npx harnesswatch</div><div class="hw-sub">github.com/Baukaalm/harnesswatch</div>');
    document.body.append(last);
    await burst([last.firstChild], 380, 1.6);
    await sleep(1800);
    mark('done');
    window.__stage.done = true;
  }

  window.__stage = { play, marks, done: false };
  return 'ready';
})();
