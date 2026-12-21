from .tasks import ping, mail, report
class Clock:
    def delay(self): pass
def go(request):
    ping.delay()
    mail.delay()
def other(request):
    Clock().delay()
def rush(request):
    ping.apply_async(queue="priority")
def monthly(request):
    report.delay()
