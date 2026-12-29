import secrets
from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from models import db
from .database import settings_transaction
from .models import Account, WalletEntry, WalletHold
from . import wallet as w
from .commerce_directory import reservation_index


def register(bp, admin):
    @bp.route('/resellers/accounts/<int:aid>/wallet', methods=['GET', 'POST'])
    @admin
    def admin_wallet(aid):
        if request.method == 'POST':
            try:
                if request.form.get('confirmed') != 'yes':
                    raise ValueError('Confirm the verified adjustment before submitting.')
                with settings_transaction(label='wallet-adjustment'):
                    account = db.session.get(Account, aid, with_for_update=True, populate_existing=True) or abort(404)
                    action = request.form.get('action', 'adjust')
                    if action == 'reverse':
                        entry_id = request.form.get('entry_id', type=int)
                        if not entry_id or entry_id < 1:
                            raise ValueError('Choose a valid adjustment.')
                        w.reverse_adjustment(account, entry_id, request.form.get('reason'), current_user.username)
                    elif action == 'adjust':
                        from .models import Wallet
                        if not db.session.get(Wallet, aid):
                            from .commerce import currency_code
                            currency_code(request.form.get('currency'))
                        w.adjust(account, request.form, current_user.username)
                    else:
                        raise ValueError('Unknown wallet action.')
            except ValueError as exc:
                flash(str(exc), 'error')
                return redirect(url_for('reseller.admin_wallet', aid=aid), code=303)
            flash('Wallet adjustment recorded.', 'success')
            return redirect(url_for('reseller.admin_wallet', aid=aid), code=303)
        account = db.session.get(Account, aid) or abort(404)
        page = max(1, request.args.get('page', 1, type=int))
        entries = WalletEntry.query.filter_by(account_id=aid).order_by(WalletEntry.id.desc()).paginate(page=page, per_page=25, error_out=False)
        hold_kind=request.args.get('hold_kind','all')
        if hold_kind not in ('all','plans','resources'): hold_kind='all'
        hold_page,holds,hold_counts=reservation_index(aid,hold_kind,max(1,request.args.get('hold_page',1,type=int)))
        from .commerce import config
        cfg=config()
        if account.state != 'active' or not (cfg.get('enabled') and cfg.get('auto_spend')):
            for hold in holds: hold.automatic=False
        keys = [f'reverse:{e.id}' for e in entries.items if e.kind in ('credit', 'debit')]
        reversed_keys = {row[0] for row in db.session.query(WalletEntry.operation_key).filter(WalletEntry.account_id == aid, WalletEntry.operation_key.in_(keys)).all()} if keys else set()
        return render_template('reseller/wallet.html', target=account, wallet=w.view(aid),
            entries=entries, holds=holds, hold_page=hold_page, hold_kind=hold_kind, hold_counts=hold_counts, reversed_keys=reversed_keys, wallet_display=w.display, nonce=secrets.token_hex(16))
