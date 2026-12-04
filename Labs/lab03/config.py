"""Конфігурація предметної області, обмежень та одиниць вимірювання"""

DOMAIN_TITLE = "Реєстр вразливостей вебзастосунку"
DOMAIN_DESCRIPTION = (
    "Сервіс обліку знахідок перевірки вебзастосунку. Категорія визначає його компонент, "
    "value — навчальну оцінку небезпеки, status — стан опрацювання знахідки."
)

VALUE_UNIT = "score"
ALERT_THRESHOLD = 7.0

MIN_VALUE = 0.0
MAX_VALUE = 10.0

ALLOWED_STATUSES = ("new", "in_progress", "done")
