"""Placeholders for external services. Wire these up later; nothing here is called yet."""
def create_fee_checkout(user, amount):
    # TODO Stripe / EasyPaisa / JazzCash: create a checkout session, return its URL,
    # and mark fees paid ONLY from the gateway's signed webhook, never from the browser.
    raise NotImplementedError
def send_sms(phone, text):
    # TODO Twilio: client.messages.create(to=phone, from_=TWILIO_NUMBER, body=text)
    raise NotImplementedError
def send_email(to, subject, html):
    # TODO SendGrid: sendgrid.SendGridAPIClient(KEY).send(Mail(...))
    raise NotImplementedError
