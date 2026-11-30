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
