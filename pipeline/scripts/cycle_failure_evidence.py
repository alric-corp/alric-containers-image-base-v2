"""Failure evidence of a finished run: the cause the API proves, in the vocabulary of ``cycle_retry_policy`` (#235, #179).

Pure functions over the answer of ``GET /actions/runs/{id}/attempts/{n}/jobs`` and the conclusion of the run. No
network, no clock, no log. The cycle runner reads the answer and passes it here; this module says which failure
code, if any, the answer proves, and what to keep in the cycle record about the jobs and the steps.

What counts as a proof, and what does not:

* The conclusion of the run (``timed_out``, ``cancelled``, ``failure``), the conclusion of each job and the
  conclusion of each step are structured fields of the API. They are the only inputs. The text of a log, an
  annotation message or the name of a step is never read to decide a cause: a step name is copied into the
  evidence (an identifier for the operator), and nothing is decided by it.
* ``TIMEOUT`` is named only when the run or a job ends ``timed_out`` and no job ended ``failure``, which needs the
  jobs to have been read: without them nothing is proven and there is no code. A job that failed is a gate that
  refused or a defect, never presumed to be the time limit.
* ``INTERRUPTED_OPERATION`` is named only for a run that ended ``cancelled`` in which a writer job (a job of the
  destination group) was cancelled while one of its steps was running and none of its steps failed: the operation
  began and did not end (a step that failed first is a refusal or a defect, not an interruption).
  A run cancelled before any step ran is not named: somebody may have cancelled it on purpose, and the policy
  does not know that cause (it is HOLD). A cancelled run does not say who cancelled it; ``INTERRUPTED_OPERATION``
  only authorizes a reconciliation (a read), never a blind repetition of a write.
* Every other run, including any run with a job that ended ``failure``, has no code: the policy reads it as an
  unknown cause and the decision is HOLD. A gate that refuses (TRUST, SCAN, coverage, the smoke) is a ``failure``
  conclusion like a defect, so no code means no repetition, which is the safe side.

What it does not cover: an infrastructure failure that the API reports as a plain ``failure`` (a runner that lost
its connection ends the job as a failure with a message and no distinct conclusion); it stays HOLD until the API
exposes it as a structured field. The ``timed_out`` conclusion is the one the API documents; no run of this
repository has ended with it yet, so the real-data tests cover the shapes that exist (a failed build, a cancelled
CI run) and the timeout is covered by constructed answers of the documented shape.
"""

TIMEOUT = 'TIMEOUT'
INTERRUPTED_OPERATION = 'INTERRUPTED_OPERATION'

TIMED_OUT, CANCELLED, FAILURE = 'timed_out', 'cancelled', 'failure'
# A step with one of these conclusions began to run; a step that is ``skipped`` or has no conclusion did not.
STEP_STARTED = ('success', 'failure', 'cancelled', 'timed_out')
MAX_FAILED_STEPS = 5

# The basis of a code (or of its absence), kept in the record so the next reader sees why.
BASIS_RUN_TIMED_OUT = 'RUN_CONCLUSION_TIMED_OUT'
BASIS_JOB_TIMED_OUT = 'JOB_CONCLUSION_TIMED_OUT'
BASIS_WRITER_CANCELLED_MID_STEP = 'WRITER_JOB_CANCELLED_WHILE_A_STEP_RAN'
BASIS_JOBS_NOT_READ = 'JOBS_NOT_READ'
BASIS_A_JOB_FAILED = 'A_JOB_FAILED'
BASIS_NONE = 'NO_STRUCTURED_CAUSE'


def _text(value):
    return isinstance(value, str)


def read_jobs(rows):
    """The jobs of an answer, reduced to what is decided on or kept; None when a row is not of the shape.

    ``rows`` is the list of ``jobs`` of the listing. A step that does not say its number, name, status and
    conclusion is read as a step that did not begin (it cannot prove otherwise); a row that is not a job object
    makes the whole answer unread.
    """
    if not isinstance(rows, list):
        return None
    jobs = []
    for row in rows:
        if not isinstance(row, dict) or not _text(row.get('name')) or not _text(row.get('status')) \
                or not (row.get('conclusion') is None or _text(row['conclusion'])):
            return None
        steps = row.get('steps')
        steps = steps if isinstance(steps, list) else []
        listed = []
        for step in steps:
            step = step if isinstance(step, dict) else {}
            number = step.get('number')
            listed.append({
                'number': number if isinstance(number, int) and not isinstance(number, bool) else None,
                'name': step.get('name') if _text(step.get('name')) else None,
                'conclusion': step.get('conclusion') if _text(step.get('conclusion')) else None})
        jobs.append({'name': row['name'], 'status': row['status'], 'conclusion': row.get('conclusion'),
                     'steps': listed})
    return jobs


def describe(jobs):
    """What the record keeps about each job: its conclusion, how many steps ran, and the steps that did not succeed."""
    out = []
    for job in jobs or ():
        ran = [step for step in job['steps'] if step['conclusion'] in STEP_STARTED]
        unsuccessful = [step for step in ran if step['conclusion'] != 'success']
        out.append({
            'name': job['name'], 'conclusion': job['conclusion'], 'steps': len(job['steps']), 'steps_ran': len(ran),
            'steps_not_success': [{'number': step['number'], 'name': step['name'], 'conclusion': step['conclusion']}
                                  for step in unsuccessful[:MAX_FAILED_STEPS]]})
    return out


def judge(run_conclusion, jobs, writers):
    """{'code', 'basis', 'jobs'}: the failure code the answer proves (None when it proves none), why, and the jobs.

    ``jobs`` is ``read_jobs`` of the answer (None when it was not read); ``writers`` are the names of the jobs of
    the workflow that write to the destination.
    """
    if jobs is None:
        # without the jobs it is not proven that no job failed, so even a run that ended ``timed_out`` has no code
        return {'code': None, 'basis': BASIS_JOBS_NOT_READ, 'jobs': []}
    summary = describe(jobs)
    if any(job['conclusion'] == FAILURE for job in jobs):
        return {'code': None, 'basis': BASIS_A_JOB_FAILED, 'jobs': summary}
    if run_conclusion == TIMED_OUT:
        return {'code': TIMEOUT, 'basis': BASIS_RUN_TIMED_OUT, 'jobs': summary}
    if any(job['conclusion'] == TIMED_OUT for job in jobs):
        return {'code': TIMEOUT, 'basis': BASIS_JOB_TIMED_OUT, 'jobs': summary}
    if run_conclusion == CANCELLED:
        names = set(writers or ())
        for job in jobs:
            if job['name'] in names and job['conclusion'] == CANCELLED \
                    and any(step['conclusion'] == CANCELLED for step in job['steps']) \
                    and not any(step['conclusion'] in (FAILURE, TIMED_OUT) for step in job['steps']):
                return {'code': INTERRUPTED_OPERATION, 'basis': BASIS_WRITER_CANCELLED_MID_STEP, 'jobs': summary}
    return {'code': None, 'basis': BASIS_NONE, 'jobs': summary}
