// a project helper that only collects documentation entries; it is not a koa router
export class SwaggerRouter {
    private entries: string[] = [];
    get(path: string, _h: unknown): void { this.entries.push(path); }
}
