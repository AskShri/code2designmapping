import psycopg2

conn = psycopg2.connect("postgresql://app@db/orders")


def list_orders():
    cur = conn.cursor()
    cur.execute("SELECT id, total FROM orders")
    return cur.fetchall()
