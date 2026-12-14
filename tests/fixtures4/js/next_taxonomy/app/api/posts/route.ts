import { getServerSession } from "next-auth/next"
import { pool } from "../../../lib/db"

export async function GET() {
  const session = await getServerSession()
  if (!session) {
    return new Response("Unauthorized", { status: 403 })
  }
  const r = await pool.query("SELECT id, title FROM posts")
  return Response.json(r.rows)
}
