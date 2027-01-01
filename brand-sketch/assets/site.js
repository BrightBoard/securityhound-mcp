const connect = document.querySelector('#connect');
if (connect) initHome();

function initHome() {
  const preview = document.querySelector('#preview');
  const switcher = preview.querySelector('.switcher');
  const closing = document.querySelector('.closing .wrap');
  const motion = matchMedia('(prefers-reduced-motion: no-preference)');
  const tabs = [...connect.querySelectorAll('[role=tab]')];
  const setup = connect.querySelector('#setup');
  const command = connect.querySelector('#command');
  const copy = connect.querySelector('#copy');
  const platforms = {
    Claude: {
      description: 'Connect Security Hound to Claude Code locally over stdio. Zero code uploaded.',
      release: 'claude mcp add securityhound -- npx -y github:BrightBoard/securityhound-mcp',
    },
    ChatGPT: {
      description: 'Start Security Hound on your machine, then link it to ChatGPT through a local tool bridge. A hosted ChatGPT connector is planned next.',
      release: 'npx -y github:BrightBoard/securityhound-mcp',
    },
    Codex: {
      description: 'Connect Security Hound to Codex locally over stdio.',
      release: 'codex mcp add securityhound -- npx -y github:BrightBoard/securityhound-mcp',
    },
    'Terminal / CI': {
      description: 'No AI app or connector needed. Run directly from any terminal or GitHub Action.',
      release: 'npx -y github:BrightBoard/securityhound-mcp scan . --fail-on high',
    },
  };

  closing.before(document.querySelector('.hero .dial').cloneNode(true));
  for (const element of document.querySelectorAll('.hero .add-label, .hero .apps, .hero .trust')) {
    closing.append(element.cloneNode(true));
  }

  const samples = new Map();
  for (const app of document.querySelectorAll('.hero .apps button')) {
    const name = app.textContent.trim();
    const button = app.cloneNode(true);
    button.removeAttribute('aria-haspopup');
    button.setAttribute('aria-controls', 'panel-chat');
    button.addEventListener('click', () => showSample(name));
    samples.set(name, button);
    switcher.append(button);
  }

  function showSample(name) {
    for (const [platform, button] of samples) {
      button.setAttribute('aria-pressed', platform === name);
    }
    preview.querySelector('.speaker').replaceChildren(samples.get(name).querySelector('svg').cloneNode(true));
    const patcher = preview.querySelector('#patcher');
    if (patcher.textContent === name) return;
    patcher.textContent = name;
    if (motion.matches) {
      preview.querySelector('.reply').animate(
        [{ transform: 'translateY(5px)', opacity: .8 }, { transform: 'none', opacity: 1 }],
        { duration: 240, easing: 'ease-out' }
      );
    }
  }
  showSample('Claude');

  let selected;
  let revision = 0;
  function choose(tab) {
    selected = tab.textContent;
    revision++;
    for (const item of tabs) {
      item.setAttribute('aria-selected', item === tab);
      item.tabIndex = item === tab ? 0 : -1;
    }
    setup.setAttribute('aria-labelledby', tab.id);
    connect.querySelector('#instructions').textContent = platforms[selected].description;
    command.textContent = platforms[selected].release;
    copy.textContent = 'Copy command';
    tab.focus({ preventScroll: true });
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => choose(tab));
    tab.addEventListener('keydown', event => {
      const next = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: tabs.length - 1 }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      choose(tabs[(next + tabs.length) % tabs.length]);
    });
  });

  for (const button of document.querySelectorAll('.apps button')) {
    button.addEventListener('click', () => {
      connect.showModal();
      choose(tabs.find(tab => tab.textContent === button.textContent.trim()));
      connect.scrollTop = 0;
    });
  }

  copy.addEventListener('click', async () => {
    const current = ++revision;
    const value = command.textContent;
    let copied = false;
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
    } catch {
      if (current !== revision || !connect.open) return;
      // A modal makes the rest of the document inert, including off-screen fields.
      const field = document.createElement('textarea');
      field.className = 'copy-field';
      field.readOnly = true;
      field.value = value;
      connect.append(field);
      try {
        field.focus({ preventScroll: true });
        field.select();
        copied = document.execCommand('copy');
      } catch {
        copied = false;
      } finally {
        field.remove();
        copy.focus({ preventScroll: true });
      }
    }
    if (current !== revision) return;
    if (!copied) window.getSelection().selectAllChildren(command);
    copy.textContent = copied ? 'Copied' : 'Copy manually';
  });

  connect.querySelector('#sample').addEventListener('click', () => {
    connect.close();
    const sampleName = samples.has(selected) ? selected : 'Claude';
    showSample(sampleName);
    samples.get(sampleName).focus({ preventScroll: true });
    preview.scrollIntoView({ behavior: motion.matches ? 'smooth' : 'instant', block: 'start' });
  });

  const report = document.querySelector('#report');
  for (const button of document.querySelectorAll('[aria-controls=report]')) {
    button.addEventListener('click', () => {
      report.showModal();
      report.scrollTop = 0;
    });
  }
  for (const button of document.querySelectorAll('[data-close]')) {
    button.addEventListener('click', () => button.closest('dialog').close());
  }
  document.querySelector('#print').addEventListener('click', () => window.print());
}
