"""Authorization-aware validation for a candidate decision."""
from security import Principal

def validate_decision(decision,evidence,principal,scope):
    if (decision not in ('confirm','reject') or not isinstance(evidence,dict)
        or not isinstance(evidence.get('reason'),str) or not evidence['reason'].strip()
        or not isinstance(principal,Principal) or not principal.actor
        or (principal.tenant_id,principal.project_id)!=scope):
        raise ValueError('scoped principal and structured evidence required')


def decide(repository,db,scope,occurrence_id,bug_id,decision,evidence,principal,expected_occurrence_bug=None):
    validate_decision(decision,evidence,principal,scope)
    return repository.decide(db,occurrence_id,bug_id,decision,evidence,principal,expected_occurrence_bug)
