import psycopg2
conn = psycopg2.connect("dbname=x")
class ItemService:
    def list(self):
        cur = conn.cursor(); cur.execute("SELECT * FROM items"); return cur.fetchall()
