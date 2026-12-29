
import re
import requests
from . import service as s

MAX_PHOTO=5*1024*1024

def fetch_photo(order_id):
    from .worker import telegram
    receipt=s.setting('receipt_photo:'+str(order_id))
    if receipt and receipt.get('source') == 'workspace':
        from .models import OrderReceipt
        from models import db
        stored = db.session.get(OrderReceipt, order_id)
        if not stored:
            raise ValueError('Receipt image is unavailable.')
        return s.cipher().decrypt(stored.image_enc), stored.mime
    return fetch_telegram_photo(receipt)

def fetch_telegram_photo(receipt):
    from .worker import telegram
    encrypted=s.setting('bot_token')
    if not receipt or not encrypted:raise ValueError('Receipt image is unavailable.')
    token=s.decrypt(encrypted)
    try:
        from panel_core.telegram_security import FILE_ID
        if not isinstance(receipt.get('file_id'),str) or not FILE_ID.fullmatch(receipt['file_id']):raise ValueError('Invalid receipt reference.')
        info=telegram(token,'getFile',{'file_id':receipt['file_id']})
        path=str(info.get('file_path',''))
        if not re.fullmatch(r'photos/[A-Za-z0-9_-]+\.(?:jpg|jpeg|png)',path) or int(info.get('file_size',0))>MAX_PHOTO:
            raise ValueError('Unsupported receipt image.')
        from panel_core.telegram_security import telegram_session, TOKEN
        if not TOKEN.fullmatch(token):raise ValueError('Invalid Telegram credentials.')
        with telegram_session() as client, client.get('https://api.telegram.org/file/bot'+token+'/'+path,timeout=(5,15),stream=True) as response:
            if response.status_code!=200:raise ValueError('Receipt could not be retrieved. Try again later.')
            from panel_core.telegram_security import bounded_body, receipt_mime
            data=bounded_body(response,MAX_PHOTO)
        return data,receipt_mime(data)
    except (requests.RequestException,RuntimeError,KeyError,TypeError):
        raise ValueError('Telegram receipt is temporarily unavailable. Please retry later.') from None


def photo_response(oid):
    from flask import Response
    data, mime = fetch_photo(oid)
    return Response(data, mimetype=mime, headers={'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff',
                    'Content-Disposition':'inline; filename="receipt"', 'Content-Security-Policy':"default-src 'none'; sandbox"})


def commerce_photo_response(row):
    from flask import Response
    if row.source == 'workspace':
        data, mime = s.cipher().decrypt(row.image_enc), row.mime
    elif row.source == 'telegram':
        data, mime = fetch_telegram_photo({'file_id':s.decrypt(row.file_enc)})
    else:
        raise ValueError('Receipt unavailable.')
    return Response(data, mimetype=mime, headers={'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff',
                    'Content-Disposition':'inline; filename="receipt"', 'Content-Security-Policy':"default-src 'none'; sandbox"})
