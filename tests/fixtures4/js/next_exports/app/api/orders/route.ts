import { prisma } from '../../../lib/prisma';
import { auth } from '../../../lib/auth';
async function GET() {
  if (!(await auth())) return new Response(null, { status: 401 });
  return Response.json(await prisma.order.findMany());
}
async function POST(req: Request) {
  return Response.json(await prisma.order.create({ data: await req.json() }));
}
export { GET, POST };
