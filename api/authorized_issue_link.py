"""Explicit operator-confirmed issue link; no browser route is exposed here.

The caller must authenticate the principal and supply server-owned GitLab
project mapping. Revalidate membership and project permission on every call.
GoClaw output, ACP metadata and issue descriptions are not authorization.
"""
from api.goclaw_intent_authorization import authorize_intent
from api.gitlab_issue_link import link_issue

def confirm_issue_link(registry,principal,channel,root,bug,gitlab_project,iid,
                       membership,permission,headers,gitlab_client,reason):
    authorize_intent(registry,principal,channel,root,bug,gitlab_project,membership,permission,headers)
    # link_issue performs project-pinned GitLab readback, takes the message
    # lock and resolves the canonical bug again inside its transaction.
    return link_issue(registry,bug,gitlab_project,iid,principal,reason,gitlab_client,message=(channel,root))
