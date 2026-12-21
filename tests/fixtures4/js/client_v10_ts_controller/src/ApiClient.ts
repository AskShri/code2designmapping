import axios, { AxiosInstance } from 'axios';
export class ApiClient {
  private http: AxiosInstance;
  constructor(baseURL: string) { this.http = axios.create({ baseURL }); }
  post(path: string, body: unknown) { return this.http.post(path, body); }
}
