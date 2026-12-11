import { test } from 'node:test'
import assert from 'node:assert/strict'
import { findTemplateLeaks, isTemplateRepository, reasonToReject } from './check-template-clean.mjs'

const LOG = '.claude-logs/2026-09-24_10-00-00_abcd1234.md'

test('session logs may be tracked, an agent worktree may not', () => {
	assert.equal(reasonToReject('.claude-logs/.gitkeep'), null)
	assert.equal(reasonToReject('.codex-logs/README.md'), null)
	assert.equal(reasonToReject(LOG), null)
	assert.match(reasonToReject('.claude/worktrees/agent-1'), /worktree/)
	assert.equal(reasonToReject('src/app/page.tsx'), null)
})

test('findTemplateLeaks names only what must not be tracked', () => {
	const leaks = findTemplateLeaks(['README.md', LOG, '.claude/worktrees/agent-1'])
	assert.deepEqual(
		leaks.map((leak) => leak.path),
		['.claude/worktrees/agent-1']
	)
})

test('the template is told apart from a project generated from it', () => {
	assert.equal(isTemplateRepository({ githubRepository: '8xsocial/starter-web-template' }), true)
	assert.equal(isTemplateRepository({ githubRepository: 'pair-7/my-app' }), false)
	assert.equal(
		isTemplateRepository({ originUrl: 'git@github.com:8xsocial/starter-web-template.git' }),
		true
	)
	assert.equal(
		isTemplateRepository({ originUrl: 'https://github.com/8xsocial/starter-web-template' }),
		true
	)
	assert.equal(isTemplateRepository({ originUrl: 'https://github.com/pair-7/my-app.git' }), false)
	assert.equal(isTemplateRepository({ originUrl: '' }), false)
})
