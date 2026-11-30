const form = document.getElementById('fork-form');
const owner = document.getElementById('fork-owner');
const settings = document.getElementById('fork-settings');

function forkUrl() {
  return `https://github.com/${encodeURIComponent(owner.value)}/HopWorld-Router`;
}

form.hidden = false;
owner.addEventListener('input', () => {
  settings.hidden = !owner.validity.valid;
  if (!settings.hidden) settings.href = `${forkUrl()}/settings/environments`;
});
form.addEventListener('submit', event => {
  event.preventDefault();
  window.location.assign(`${forkUrl()}/actions/workflows/online-install.yml`);
});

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
