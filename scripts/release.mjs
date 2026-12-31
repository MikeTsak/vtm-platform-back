/**
 * Versions for scripts/deploy.mjs. A version is a Git tag (v1.3.1) on the last
 * commit: nothing here commits, or changes a file that is in Git.
 * The same file is in back/scripts and front/scripts (two repos); change both.
 */
import { execFileSync } from 'node:child_process';

const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trimEnd();

/** The last commit, as "abc1234". */
export const headCommit = (cwd) => git(cwd, 'rev-parse', '--short', 'HEAD');

/** The highest version tag in this branch's history ("v1.3.0"), or null. */
export const lastTag = (cwd) => git(cwd, 'tag', '--merged', 'HEAD', '--sort=-v:refname', '--list', 'v[0-9]*').split('\n')[0] || null;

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

/** Tags what went live, with the messages of the commits since the tag before. */
export function tagRelease(cwd, version, commit = 'HEAD') {
  const tag = `v${version}`;
  if (git(cwd, 'tag', '--list', tag)) return { tag, isNew: false };
  const prev = lastTag(cwd);
  const changes = git(cwd, 'log', '--no-merges', '--format=- %s', prev ? `${prev}..${commit}` : commit);
  git(cwd, 'tag', '-a', tag, commit, '-m', tag, '-m', changes || 'No new commits.');
  return { tag, isNew: true };
}
