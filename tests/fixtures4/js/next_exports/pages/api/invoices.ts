import { prisma } from '../../lib/prisma';
import { withAuth } from '../../lib/auth';
async function handler(req, res) {
  res.json(await prisma.invoice.findMany());
}
export default withAuth(handler);
