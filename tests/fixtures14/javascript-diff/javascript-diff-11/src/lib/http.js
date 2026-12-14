const GITHUB_API = 'https://api.github.com';

export const request = async (options) => {
  const res = await fetch(options.url, {
    method: options.method || 'GET',
    headers: { 'Content-Type': 'application/json', ...options.headers },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
};

export const getRepos = (user) => request({ url: `${GITHUB_API}/users/${user}/repos` });
