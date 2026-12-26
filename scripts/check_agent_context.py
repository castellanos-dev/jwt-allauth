"""Verify the shared agent instructions and local links without installing Django."""

from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / '.agents/skills'
CLAUDE = ROOT / '.claude'


def aliases():
    yield ROOT / 'CLAUDE.md', ROOT / 'AGENTS.md'
    for skill in SKILLS.glob('*/SKILL.md'):
        yield CLAUDE / 'skills' / skill.parent.name, skill.parent


def check():
    for alias, target in aliases():
        if not alias.is_symlink() or alias.resolve() != target or not target.exists():
            yield f'{alias.relative_to(ROOT)} must link to {target.relative_to(ROOT)}'

    for path in (CLAUDE / 'skills').iterdir():
        if path.is_symlink() and not (path / 'SKILL.md').is_file():
            yield f'{path.relative_to(ROOT)} is a broken skill link'

    yield from check_documents()


def check_documents():
    documents = [ROOT / 'AGENTS.md', ROOT / '.windsurf/rules/agents.md']
    documents.extend((ROOT / '.agents').rglob('*.md'))
    documents.extend((CLAUDE / 'agents').glob('*.md'))
    for path in documents:
        relative = path.relative_to(ROOT)
        text = path.read_text(encoding='utf-8')
        if path.name == 'SKILL.md' or path.parent == CLAUDE / 'agents':
            name = path.parent.name if path.name == 'SKILL.md' else path.stem
            header = text.split('---\n', 2)
            if len(header) != 3 or header[0] or f'name: {name}' not in header[1].splitlines():
                yield f'{relative} needs front matter matching {name}'
            if len(header) != 3 or not re.search(r'^description: \S', header[1], re.MULTILINE):
                yield f'{relative} needs a description'
        for link in re.findall(r'\]\(([^)]+)\)', text):
            if '://' in link or link.startswith('#'):
                continue
            target = (path.parent / link.split('#')[0]).resolve()
            if not target.is_relative_to(ROOT) or not target.exists():
                yield f'{relative} links to missing or external path {link}'


if __name__ == '__main__':
    errors = list(check())
    if errors:
        sys.exit('\n'.join(errors))
    print('Agent links and entry points verified.')
