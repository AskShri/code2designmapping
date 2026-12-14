import NextAuth from 'next-auth';
export const authOptions = { providers: [] };
export const { auth, handlers } = NextAuth(authOptions);
export function withAuth(fn) { return async (req, res) => ((await auth()) ? fn(req, res) : res.status(401).end()); }
