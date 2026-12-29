import secrets


def ensure_subscription_token(session, model, subscription_id, *, commit=True):
    row = session.query(model).filter_by(id=subscription_id).with_for_update().populate_existing().first()
    if row is None:
        return None
    if not (row.token or '').strip():
        row.token = secrets.token_urlsafe(32)
        if commit:
            session.commit()
        else:
            session.flush()
    return row
