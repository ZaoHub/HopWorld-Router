const themeSelect = document.getElementById('theme-select');
const themes = ['dark', 'light', 'system'];
let theme = 'dark';
try {
  const saved = localStorage.getItem('hopworld-theme');
  if (themes.includes(saved)) theme = saved;
} catch {
  // Theme switching remains available without storage.
}
document.documentElement.dataset.theme = theme;
themeSelect.value = theme;
themeSelect.closest('label').hidden = false;
themeSelect.addEventListener('change', () => {
  document.documentElement.dataset.theme = themeSelect.value;
  try {
    localStorage.setItem('hopworld-theme', themeSelect.value);
  } catch {
    // Browsing in this tab still uses the selected theme.
  }
});

const docSearch = document.getElementById('doc-search');
if (docSearch) {
  const entries = [...document.querySelectorAll('#guide-list article')];
  const empty = document.getElementById('docs-empty');
  document.getElementById('doc-search-field').hidden = false;
  docSearch.addEventListener('input', () => {
    const query = docSearch.value.trim().toLowerCase();
    for (const entry of entries) entry.hidden = !entry.textContent.toLowerCase().includes(query);
    empty.hidden = entries.some(entry => !entry.hidden);
  });
}

const gallery = document.getElementById('console-gallery');
if (gallery) {
  const buttons = [...gallery.querySelectorAll('[data-view]')];
  function selectScreenshot(active) {
    for (const button of buttons) {
      const selected = button === active;
      button.setAttribute('aria-pressed', String(selected));
      document.getElementById(button.dataset.view).hidden = !selected;
    }
  }
  selectScreenshot(buttons[0]);
  gallery.querySelector('.gallery-controls').hidden = false;
  for (const button of buttons) button.addEventListener('click', () => selectScreenshot(button));
}

if (navigator.clipboard) {
  for (const button of document.querySelectorAll('[data-copy]')) {
    const command = document.getElementById(button.dataset.copy);
    const label = button.textContent;
    button.hidden = false;
    let reset;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(command.textContent.trim());
        button.textContent = '已复制';
      } catch {
        button.textContent = '请手动复制';
      }
      clearTimeout(reset);
      reset = setTimeout(() => { button.textContent = label; }, 1800);
    });
  }
}
