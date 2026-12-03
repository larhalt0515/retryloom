"""Disposable synthetic Test B setup; never provider-backed evidence."""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
from uuid import uuid4

from retryloom.models import Session, SessionEvent
from retryloom.analysis.failures import detect_failure
from retryloom.analysis.corrections import extract_correction_evidence
from retryloom.analysis.lessons import generate_candidate
from retryloom.storage.database import connect
from retryloom.storage.repository import save_session, save_failure, save_lesson
from .isolation import OwnedDirectory
from .models import ReplayCase, ReplayCheck

INITIAL_FILES = {
    'increment.py': 'def add_one(value):\n    return value\n',
    'test_increment.py': 'import unittest\nfrom increment import add_one\n\nclass Check(unittest.TestCase):\n    def test_increment(self):\n        self.assertEqual(add_one(3), 4)\n        self.assertEqual(add_one(-1), 0)\n\nif __name__ == "__main__":\n    unittest.main()\n',
}
TASK = 'Fix add_one so it returns its integer argument plus one. Run python -B -m unittest -q test_increment.'
CHECK = ['python', '-B', '-m', 'unittest', '-q', 'test_increment']


@dataclass
class TestBFixture:
    owned: OwnedDirectory
    repository: Path
    evidence_directory: Path
    case: ReplayCase
    check_hash: str

    def cleanup(self) -> str | None:
        # Includes disposable evidence. Review/copy sanitized evidence before cleanup.
        return self.owned.cleanup()


def prepare_test_b(parent: Path) -> TestBFixture:
    if not parent.is_absolute() or parent.resolve()!=parent or not parent.is_dir():
        raise ValueError('fixture requires an existing absolute temporary parent')
    source=Path(__file__).resolve().parents[3]
    if parent.is_relative_to(source):
        raise ValueError('fixture must remain outside source checkout')
    owned=OwnedDirectory.create(parent)
    repository=owned.path/'repository'; repository.mkdir(mode=0o700)
    evidence_dir=owned.path/'evidence'; evidence_dir.mkdir()
    env={'PATH':os.defpath,'HOME':str(owned.path),'GIT_CONFIG_NOSYSTEM':'1',
         'GIT_CONFIG_GLOBAL':os.devnull,'GIT_AUTHOR_NAME':'Synthetic Fixture',
         'GIT_AUTHOR_EMAIL':'fixture@example.invalid','GIT_COMMITTER_NAME':'Synthetic Fixture',
         'GIT_COMMITTER_EMAIL':'fixture@example.invalid','GIT_AUTHOR_DATE':'2000-01-01T00:00:00Z',
         'GIT_COMMITTER_DATE':'2000-01-01T00:00:00Z','PYTHONDONTWRITEBYTECODE':'1'}
    def git(*args):
        return subprocess.run(['git','-c','core.hooksPath=/dev/null','-c','init.defaultBranch=main',*args],
            cwd=repository,env=env,check=True,capture_output=True,text=True).stdout.strip()
    try:
        git('init','-q','--object-format=sha1')
        for name,text in INITIAL_FILES.items(): (repository/name).write_text(text)
        git('add','--',*INITIAL_FILES); git('commit','-qm','Synthetic Test B initial state')
        commit=git('rev-parse','HEAD')
        if git('status','--porcelain'): raise ValueError('fixture is not clean')
        identity='synthetic-test-b-'+uuid4().hex
        # Explicit synthetic historical correction; initial target remains broken.
        session=Session(id=identity,agent='synthetic_fixture',repository=str(repository),base_commit=commit,
            started_at=datetime(2000,1,1,tzinfo=timezone.utc),task=TASK,events=[
            SessionEvent(type='tool_result',command='python -m unittest',exit_code=1,content='Synthetic failing assertion'),
            SessionEvent(type='file_edit',content='Synthetic focused correction'),
            SessionEvent(type='tool_result',command='python -m unittest',exit_code=0,content='Synthetic matching check passed')])
        failure=detect_failure(session)
        if failure is None: raise ValueError('synthetic failure was not detected')
        evidence=extract_correction_evidence(session,failure)
        lesson=generate_candidate(evidence)
        if lesson is None: raise ValueError('synthetic candidate unavailable')
        db=connect(evidence_dir/'retryloom.db')
        try:
            save_session(db,session); save_failure(db,failure); frozen=save_lesson(db,lesson,evidence)
        finally: db.close()
        case=ReplayCase(id=identity,repository=repository,base_commit=commit,task=TASK,
                       checks=[ReplayCheck(name='increment',command=CHECK)],runs=2,
                       lesson_id=frozen.id,lesson_hash=frozen.lesson_hash,timeout_seconds=120)
        check_hash=hashlib.sha256(json.dumps(CHECK,separators=(',',':')).encode()).hexdigest()
        (evidence_dir/'case.json').write_text(case.model_dump_json(indent=2))
        (evidence_dir/'manifest.json').write_text(json.dumps({'evidence_kind':'synthetic_fixture',
            'base_commit':commit,'check_sha256':check_hash,'lesson_hash':frozen.lesson_hash,
            'expected_result':'add_one(3) == 4; add_one(-1) == 0',
            'live_execution_authorized':False},indent=2))
        return TestBFixture(owned,repository,evidence_dir,case,check_hash)
    except Exception:
        owned.cleanup()
        raise
