-- SPDX-License-Identifier: Apache-2.0
-- Repeat tenant authority subject binding at the durable append boundary.
-- The application verifier validates the JWS; this function independently
-- confirms that the signed revoker is the subject of the active registered key.
CREATE OR REPLACE FUNCTION public.ada_append_authorized_revocation_v1(
  p_tenant_id uuid, p_expected_epoch bigint, p_authorization jsonb, p_signed_request text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_event jsonb;
  v_digest text := pg_catalog.encode(
    pg_catalog.sha256(pg_catalog.convert_to(p_signed_request, 'UTF8')), 'hex'
  );
  v_authority public.ada_trust_anchors%rowtype;
BEGIN
  IF pg_catalog.jsonb_typeof(p_authorization) IS DISTINCT FROM 'object'
     OR p_authorization->>'event_digest' IS DISTINCT FROM v_digest
     OR p_authorization->>'tenant_id' IS DISTINCT FROM p_tenant_id::text
     OR coalesce(p_authorization->>'jti', '') = ''
     OR coalesce(p_authorization->>'revoker_key_id', '') = ''
     OR coalesce(p_authorization->>'revoker', '') = '' THEN
    RAISE EXCEPTION 'adae:revocation_authorization_mismatch authorization does not bind the signed request'
      USING ERRCODE='22023';
  END IF;

  IF p_authorization->>'authority' = 'tenant' THEN
    SELECT * INTO v_authority
      FROM public.ada_trust_anchors
     WHERE tenant_id = p_tenant_id
       AND key_type = 'revocation_authority'
       AND key_id = p_authorization->>'revoker_key_id'
       AND subject = p_authorization->>'revoker'
       AND jwk_thumbprint = p_authorization->>'revoker_key_thumbprint'
       AND status = 'active'
       AND (valid_from IS NULL OR valid_from <= pg_catalog.clock_timestamp())
       AND (valid_until IS NULL OR valid_until > pg_catalog.clock_timestamp())
     FOR SHARE;
    IF v_authority.id IS NULL THEN
      RAISE EXCEPTION 'adae:revocation_authority_subject_mismatch tenant revoker is not the active registered authority subject'
        USING ERRCODE='42501';
    END IF;
    IF p_authorization->>'scope_chain_digest' IS NOT NULL
       OR p_authorization->>'scope_hop' IS NOT NULL THEN
      RAISE EXCEPTION 'adae:revocation_scope_invalid tenant authority request must not carry a delegation scope'
        USING ERRCODE='22023';
    END IF;
  ELSIF p_authorization->>'authority' = 'delegation' THEN
    IF coalesce(p_authorization->>'scope_chain_digest', '') !~ '^[a-f0-9]{64}$'
       OR coalesce(p_authorization->>'scope_hop', '') !~ '^(0|[1-9][0-9]*)$' THEN
      RAISE EXCEPTION 'adae:revocation_scope_invalid delegated authority requires a verified scope digest and hop'
        USING ERRCODE='22023';
    END IF;
  ELSE
    RAISE EXCEPTION 'adae:revocation_authority_invalid authority must be tenant or delegation'
      USING ERRCODE='22023';
  END IF;

  v_event := public.ada_append_revocation_event(
    p_tenant_id, p_expected_epoch, p_authorization->>'subject_digest',
    p_authorization->>'reason_code',
    pg_catalog.to_timestamp((p_authorization->>'effective_at')::bigint),
    v_digest, p_signed_request
  );
  INSERT INTO public.ada_revocation_authorizations(
    tenant_id,event_digest,request_jti,subject_type,subject_digest,authority,revoker,
    revoker_key_id,revoker_key_thumbprint,scope_chain_digest,scope_hop
  ) VALUES (
    p_tenant_id,v_digest,p_authorization->>'jti',p_authorization->>'subject_type',
    p_authorization->>'subject_digest',p_authorization->>'authority',p_authorization->>'revoker',
    p_authorization->>'revoker_key_id',p_authorization->>'revoker_key_thumbprint',
    p_authorization->>'scope_chain_digest',(p_authorization->>'scope_hop')::integer
  );
  RETURN v_event;
END
$$;
REVOKE ALL ON FUNCTION public.ada_append_authorized_revocation_v1(uuid,bigint,jsonb,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_append_authorized_revocation_v1(uuid,bigint,jsonb,text) TO service_role;
