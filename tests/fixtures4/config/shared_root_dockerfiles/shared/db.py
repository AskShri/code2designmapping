import psycopg2


def list_items():
    conn = psycopg2.connect("postgresql://db/shop")
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM items")
    return cur.fetchall()
