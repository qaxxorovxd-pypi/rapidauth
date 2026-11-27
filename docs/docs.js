/* Shared, progressively enhanced navigation for both static pages. */
(() => {
  'use strict';
  const $ = selector => document.querySelector(selector);
  const $$ = selector => [...document.querySelectorAll(selector)];
  const root = document.documentElement;
  const mobile = matchMedia('(max-width: 1024px)');
  const sidebar = $('#sidebar');
  const menuButton = $('#menu-toggle');
  const overlay = $('#overlay');
  const search = $('#doc-search');
  const status = $('#search-status');
  const groups = $$('.sidebar-group');
  const sections = $$('.doc-section[id]');
  const links = $$('.sidebar-link');
  const content = $('#main-content');
  const footer = $('body > footer');
  let previousFocus = null;
  let currentSection = '';

  const themeButton = $('.theme-toggle');
  function updateThemeButton() {
    const dark = root.dataset.theme === 'dark';
    themeButton?.setAttribute('aria-label', `Switch to ${dark ? 'light' : 'dark'} theme`);
    themeButton?.setAttribute('aria-pressed', String(dark));
    if (themeButton) themeButton.title = themeButton.getAttribute('aria-label');
  }
  themeButton?.addEventListener('click', () => {
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('rapidauth-theme', root.dataset.theme); } catch (_) {}
    updateThemeButton();
  });
  updateThemeButton();

  function setMenu(open, restoreFocus = true) {
    if (!sidebar) return;
    open = open && mobile.matches;
    sidebar.classList.toggle('open', open);
    sidebar.inert = mobile.matches && !open;
    sidebar.setAttribute('aria-hidden', String(mobile.matches && !open));
    menuButton.setAttribute('aria-expanded', String(open));
    overlay.hidden = !open;
    document.body.classList.toggle('menu-open', open);
    if (content) content.inert = open;
    if (footer) footer.inert = open;
    if (open) {
      previousFocus = document.activeElement;
      search.focus();
    } else if (restoreFocus && previousFocus) {
      previousFocus.focus();
      previousFocus = null;
    }
  }
  menuButton?.addEventListener('click', () => setMenu(!sidebar.classList.contains('open')));
  $('#close-menu')?.addEventListener('click', () => setMenu(false));
  overlay?.addEventListener('click', () => setMenu(false));
  mobile.addEventListener('change', () => {
    setMenu(false, false);
    const siteLinks = $('#site-links');
    siteLinks?.classList.remove('open');
    $('.site-menu-toggle')?.setAttribute('aria-expanded', 'false');
  });
  setMenu(false, false);

  const siteMenuButton = $('.site-menu-toggle');
  const siteLinks = $('#site-links');
  function closeSiteMenu() {
    siteLinks?.classList.remove('open');
    siteMenuButton?.setAttribute('aria-expanded', 'false');
  }
  siteMenuButton?.addEventListener('click', () => {
    const open = siteLinks.classList.toggle('open');
    siteMenuButton.setAttribute('aria-expanded', String(open));
  });
  document.addEventListener('click', event => {
    if (event.target.closest('#site-links a') || !event.target.closest('#nav')) closeSiteMenu();
  });

  groups.forEach((group, index) => {
    const toggle = group.querySelector('.group-toggle');
    const list = group.querySelector('.sidebar-items');
    list.id = `nav-group-${index}`;
    toggle.setAttribute('aria-controls', list.id);
    toggle.addEventListener('click', () => {
      const collapsed = group.classList.toggle('collapsed');
      toggle.setAttribute('aria-expanded', String(!collapsed));
    });
  });

  let collapsedBeforeSearch = null;
  function filterNavigation() {
    const query = search.value.toLocaleLowerCase().trim();
    if (query && !collapsedBeforeSearch) {
      collapsedBeforeSearch = groups.map(group => group.classList.contains('collapsed'));
    }
    let count = 0;
    links.forEach(link => {
      const section = document.getElementById(link.hash.slice(1));
      const matches = !query || `${link.textContent} ${section?.textContent || ''}`.toLocaleLowerCase().includes(query);
      link.closest('li').hidden = !matches;
      if (matches) count++;
    });
    groups.forEach((group, index) => {
      group.hidden = ![...group.querySelectorAll('li')].some(item => !item.hidden);
      const collapsed = query ? false : (collapsedBeforeSearch?.[index] || false);
      group.classList.toggle('collapsed', collapsed);
      group.querySelector('.group-toggle').setAttribute('aria-expanded', String(!collapsed));
    });
    status.textContent = query ? (count ? `${count} matching ${count === 1 ? 'section' : 'sections'}` : 'No sections found. Try another term.') : '';
    if (!query) collapsedBeforeSearch = null;
  }
  search?.addEventListener('input', filterNavigation);
  search?.addEventListener('keydown', event => {
    if (event.key === 'Enter') {
      const first = links.find(link => !link.closest('li').hidden);
      if (first) first.click();
    }
  });

  document.addEventListener('keydown', event => {
    const editing = event.target.closest('input, textarea, select, [contenteditable="true"]');
    if (event.key === '/' && !editing && search && !event.ctrlKey && !event.metaKey && !event.altKey) {
      event.preventDefault();
      if (mobile.matches) setMenu(true);
      search.focus();
    }
    if (event.key === 'Escape') {
      if (sidebar?.classList.contains('open')) setMenu(false);
      else if (search && document.activeElement === search) {
        search.value = '';
        filterNavigation();
        search.blur();
      }
      if (siteLinks?.classList.contains('open')) {
        closeSiteMenu();
        siteMenuButton.focus();
      }
    }
    if (event.key === 'Tab' && sidebar?.classList.contains('open')) {
      const focusable = [...sidebar.querySelectorAll('a[href], button, input')].filter(el => el.offsetParent !== null && !el.disabled);
      const first = focusable[0], last = focusable.at(-1);
      if (event.shiftKey && (document.activeElement === first || !sidebar.contains(document.activeElement))) {
        event.preventDefault(); last?.focus();
      } else if (!event.shiftKey && (document.activeElement === last || !sidebar.contains(document.activeElement))) {
        event.preventDefault(); first?.focus();
      }
    }
  });

  links.forEach(link => link.addEventListener('click', () => {
    if (mobile.matches) {
      setMenu(false, false);
      const target = document.getElementById(link.hash.slice(1));
      target?.setAttribute('tabindex', '-1');
      target?.focus({ preventScroll: true });
    }
  }));

  // Add stable heading links and a contextual table of contents.
  sections.forEach(section => {
    section.querySelectorAll('h2,h3').forEach((heading, index) => {
      if (!heading.id) heading.id = `${section.id}-${index}`;
      const anchor = document.createElement('a');
      anchor.className = 'anchor-link';
      anchor.href = '#' + heading.id;
      anchor.textContent = '#';
      anchor.setAttribute('aria-label', `Link to ${heading.textContent}`);
      heading.append(anchor);
    });
  });
  function updateActiveSection() {
    const offset = mobile.matches ? 145 : 115;
    let active = sections[0];
    for (const section of sections) {
      if (section.getBoundingClientRect().top <= offset) active = section;
      else break;
    }
    if (!active) return;
    links.forEach(link => {
      const selected = link.hash === '#' + active.id;
      link.classList.toggle('active', selected);
      if (selected) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
    if (currentSection !== active.id) {
      currentSection = active.id;
      const title = active.querySelector('h1,h2')?.childNodes[0]?.textContent || 'Documentation';
      if ($('#current-section')) $('#current-section').textContent = title;
      const toc = $('#page-toc-links');
      if (toc) {
        toc.replaceChildren();
        [active, ...active.querySelectorAll('h3')].forEach(target => {
          const a = document.createElement('a');
          a.href = '#' + target.id;
          a.textContent = target === active ? title : target.childNodes[0].textContent;
          toc.append(a);
        });
      }
    }
    let activeToc = null;
    $$('#page-toc-links a').forEach(link => {
      const target = document.getElementById(link.hash.slice(1));
      if (target?.getBoundingClientRect().top <= offset) activeToc = link;
      link.classList.remove('active');
    });
    activeToc?.classList.add('active');
  }
  let scrollPending = false;
  window.addEventListener('scroll', () => {
    if (scrollPending) return;
    scrollPending = true;
    requestAnimationFrame(() => {
      $('#nav')?.classList.toggle('scrolled', scrollY > 20);
      updateActiveSection();
      scrollPending = false;
    });
  }, { passive: true });
  window.addEventListener('hashchange', updateActiveSection);
  updateActiveSection();

  // Copy feedback reflects clipboard success; failures leave the code selectable.
  async function copyText(text, button, label) {
    const initial = label.textContent;
    try {
      await navigator.clipboard.writeText(text);
      label.textContent = 'Copied';
      button.classList.add('copied');
      $('#copy-status').textContent = 'Code copied to clipboard.';
    } catch (_) {
      label.textContent = 'Select code';
      $('#copy-status').textContent = 'Clipboard unavailable. Select the code and copy it manually.';
      const code = button.closest('.code-block')?.querySelector('code');
      if (code) {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges(); selection.addRange(range);
      }
    }
    setTimeout(() => { label.textContent = initial; button.classList.remove('copied'); }, 2000);
  }
  $$('.code-block').forEach(block => {
    if (!block.querySelector('.copy-btn')) {
      const button = document.createElement('button');
      button.type = 'button'; button.className = 'copy-btn'; button.textContent = 'Copy';
      button.setAttribute('aria-label', 'Copy code'); block.append(button);
    }
  });
  document.addEventListener('click', event => {
    const button = event.target.closest('.copy-btn, [data-copy]');
    if (!button) return;
    const text = button.dataset.copy ?? button.closest('.code-block')?.querySelector('code')?.textContent;
    if (text) copyText(text.trim(), button, button.querySelector('.copy-hint') || button);
  });
  $$('pre, .table-wrap').forEach(el => {
    el.tabIndex = 0;
    el.setAttribute('role', 'region');
    el.setAttribute('aria-label', el.tagName === 'PRE' ? 'Code example, scroll horizontally if needed' : 'Reference table, scroll horizontally if needed');
  });

  // Accessible example tabs: click, arrows, Home and End all use the same state.
  const tabs = $$('.tab-btn[data-tab]');
  function selectTab(tab, focus = false) {
    tabs.forEach(button => {
      const selected = button === tab;
      button.classList.toggle('active', selected);
      button.setAttribute('aria-selected', String(selected));
      button.tabIndex = selected ? 0 : -1;
      const panel = document.getElementById(button.dataset.tab);
      panel.hidden = !selected;
      panel.classList.toggle('active', selected);
    });
    if (focus) tab.focus();
  }
  tabs.forEach((tab, index) => {
    tab.id = `example-tab-${index}`;
    tab.setAttribute('aria-controls', tab.dataset.tab);
    document.getElementById(tab.dataset.tab).setAttribute('aria-labelledby', tab.id);
    tab.addEventListener('click', () => selectTab(tab));
    tab.addEventListener('keydown', event => {
      let next;
      if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
      if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      if (next !== undefined) { event.preventDefault(); selectTab(tabs[next], true); }
    });
  });
  if (tabs.length) selectTab(tabs.find(tab => tab.classList.contains('active')) || tabs[0]);
  if (window.hljs) window.hljs.highlightAll();
})();
