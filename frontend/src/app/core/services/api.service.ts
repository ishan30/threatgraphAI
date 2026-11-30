import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';
import type {
  AttackPathResponse, EntityDetailResponse, GraphNodeData, GraphResponse, InvestigationResponse,
} from '../models/graph.types';

export interface DemoResponse {
  defaultFocusId: string;
  scenarios: { id: string; label: string }[];
}

/** Thin wrappers over the REST API. Relative URLs go through the dev-server proxy. */
@Injectable({ providedIn: 'root' })
export class ApiService {
  private http = inject(HttpClient);

  demo(): Observable<DemoResponse> {
    return this.http.get<DemoResponse>('/api/demo');
  }

  search(q: string): Observable<GraphNodeData[]> {
    return this.http.get<GraphNodeData[]>('/api/search', { params: { q } });
  }

  entity(id: string): Observable<EntityDetailResponse> {
    return this.http.get<EntityDetailResponse>(`/api/entity/${id}`);
  }

  graph(id: string, scope: '2hop' | 'full'): Observable<GraphResponse> {
    return this.http.get<GraphResponse>(`/api/graph/${id}`, { params: new HttpParams().set('scope', scope) });
  }

  attackPath(id: string): Observable<AttackPathResponse> {
    return this.http.get<AttackPathResponse>(`/api/attack-path/${id}`);
  }

  investigate(id: string): Observable<InvestigationResponse> {
    return this.http.post<InvestigationResponse>('/api/investigate', { entityId: id });
  }
}
