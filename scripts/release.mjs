/**
 * Release bookkeeping for scripts/deploy.mjs: what is uncommitted, the next
 * version number, and the Git tag for what went live.
 * The same file is in back/scripts and front/scripts (two repos); change both.
 */
import { execFileSync } from 'node:child_process';

const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trimEnd();

/** Uncommitted files (new ones too), except the ones the deploy itself writes. */
export function uncommitted(cwd, generated = []) {
  return git(cwd, '-c', 'core.quotePath=false', 'status', '--porcelain', '-uall').split('\n').filter(Boolean)
    .map((line) => line.slice(3)).filter((file) => !generated.includes(file));
}

/** The newest version tag in this branch's history ("v1.0.381"), or null. */
export function lastTag(cwd) {
  try {
    return git(cwd, 'describe', '--tags', '--abbrev=0', '--match', 'v[0-9]*');
  } catch {
    return null;
  }
}

/**
 * Counted from the last tag: a deploy that failed left no tag, so trying again
 * gives the same number. A higher number written in package.json wins, which is
 * how to jump ahead (1.0.382 to 1.3.0).
 */
export function nextVersion(cwd, current, type = 'patch') {
  const i = ['major', 'minor', 'patch'].indexOf(type);
  if (i === -1) throw new Error(`unknown --bump "${type}": use patch, minor or major`);
  const n = (lastTag(cwd) || current || '1.0.0').replace(/^v/, '').split('.').map(Number);
  const next = n.map((x, k) => (k < i ? x : k === i ? x + 1 : 0)).join('.');
  return next.localeCompare(current || next, 'en', { numeric: true }) < 0 ? current : next;
}

/** The commit that is checked out, as "abc1234". */
export const headCommit = (cwd) => git(cwd, 'rev-parse', '--short', 'HEAD');

/** Commits just these files, if they changed. */
export function commitRelease(cwd, version, files) {
  if (!git(cwd, 'status', '--porcelain', '--', ...files)) return;
  git(cwd, 'commit', '-m', `chore: release v${version}`, '--', ...files);
}

/** Tags what went live, with the list of changes since the tag before. */
export function tagRelease(cwd, version, commit = 'HEAD') {
  const tag = `v${version}`;
  if (git(cwd, 'tag', '--list', tag)) return { tag, isNew: false, changes: [] };
  const prev = lastTag(cwd);
  const changes = git(cwd, 'log', '--no-merges', '--format=%s', prev ? `${prev}..${commit}` : commit)
    .split('\n').filter((s) => s && !/^chore: (release|bump version)/.test(s));
  git(cwd, 'tag', '-a', tag, commit, '-m', tag, '-m', changes.map((s) => `- ${s}`).join('\n') || 'No code changes.');
  return { tag, isNew: true, changes };
}
