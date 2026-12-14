from .tasks import ping, mail
class Clock:
    def delay(self): pass
def go(request):
    ping.delay()
    mail.delay()
def other(request):
    Clock().delay()
