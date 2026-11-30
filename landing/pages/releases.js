const api = 'https://api.github.com/repos/ZaoHub/HopWorld-Router';
const releasePath = '/ZaoHub/HopWorld-Router/releases/';

async function getGitHub(path) {
  const response = await fetch(api + path, { signal: AbortSignal.timeout(7000) });
  if (!response.ok) throw Error('GitHub API unavailable');
  return response.json();
}

function releaseUrl(raw) {
  try {
    const url = new URL(raw);
    if (url.origin === 'https://github.com' && url.pathname.startsWith(releasePath)) return url.href;
  } catch {
    // An incomplete asset entry can be omitted.
  }
  return null;
}

function releaseChannel(release) {
  if (release.tag_name === 'runtime-v1') return 'runtime';
  return release.prerelease ? 'beta' : 'stable';
}

const releaseTitle = { stable: '正式版', beta: '测试预发布', runtime: '运行时快照' };
const dateFormat = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium' });
const metrics = document.getElementById('project-metrics');
if (metrics) {
  getGitHub('').then(repo => {
    document.getElementById('repo-stars').textContent = `Stars ${repo.stargazers_count}`;
    document.getElementById('repo-forks').textContent = `Forks ${repo.forks_count}`;
  }).catch(() => {});
  getGitHub('/releases/latest').then(release => {
    const date = new Date(release.published_at);
    document.getElementById('latest-version').textContent = `${release.tag_name} · ${dateFormat.format(date)}`;
  }).catch(() => {});
}

function element(tag, text, className) {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (className) el.className = className;
  return el;
}

function renderRelease(release) {
  const card = element('article', '', 'card');
  const channel = releaseTitle[releaseChannel(release)];
  const date = dateFormat.format(new Date(release.published_at));
  const notesUrl = releaseUrl(release.html_url);
  card.append(element('h3', release.tag_name), element('p', `${channel} · ${date}`, 'quiet'));
  const list = element('ul', '', 'assets');
  for (const asset of release.assets) {
    const url = releaseUrl(asset.browser_download_url);
    if (!url) continue;
    const row = element('li');
    const link = element('a', asset.name);
    link.href = url;
    const size = asset.size >= 1024 * 1024 ? `${(asset.size / (1024 * 1024)).toFixed(1)} MiB` : `${Math.ceil(asset.size / 1024)} KiB`;
    row.append(link, element('small', size));
    list.append(row);
  }
  card.append(list.children.length ? list : element('p', '该版本暂无单独上传的安装资产。'));
  if (notesUrl) {
    const link = element('a', '更新日志与源代码');
    link.href = notesUrl;
    card.append(link);
  }
  return card;
}

const results = document.getElementById('release-results');
if (results) {
  const controls = document.getElementById('release-controls');
  const channel = document.getElementById('release-channel');
  const version = document.getElementById('release-version');
  const status = document.getElementById('release-status');
  status.textContent = '正在读取 GitHub 发布记录…';
  getGitHub('/releases?per_page=50').then(response => {
    const releases = response.filter(r => !r.draft && r.tag_name && r.published_at && Array.isArray(r.assets));
    if (!releases.length) throw Error('No release metadata');

    function renderVersion() {
      const release = releases.find(r => r.tag_name === version.value);
      results.replaceChildren();
      if (release) results.append(renderRelease(release));
    }

    function filterChannel() {
      const available = releases.filter(r => channel.value === 'all' || releaseChannel(r) === channel.value);
      version.replaceChildren(...available.map(r => new Option(r.tag_name, r.tag_name)));
      version.disabled = !available.length;
      status.textContent = available.length ? `该渠道有 ${available.length} 个公开版本。` : '该渠道暂无公开版本。';
      renderVersion();
    }

    controls.hidden = false;
    channel.addEventListener('change', filterChannel);
    version.addEventListener('change', renderVersion);
    filterChannel();
  }).catch(() => {
    status.textContent = '暂时无法加载实时版本。下方提供已知版本，完整记录可在 GitHub Releases 查看。';
  });
}
