"""Rules governing explicit candidate decisions."""
def decision_effect(decision,source):
    if decision!='confirm':return 'none'
    return 'link_alert' if source=='graylog_alert' else 'reassign_occurrence'
