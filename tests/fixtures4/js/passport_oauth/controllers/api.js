const { Octokit } = require('@octokit/rest');

exports.getGithub = async (req, res) => {
  const github = new Octokit();
  const { data: repo } = await github.repos.get({ owner: 'sahat', repo: 'hackathon-starter' });
  res.json(repo);
};
