-- Roles do conector. As senhas NÃO ficam aqui: o script criar_banco.py define pelo ambiente.
-- atend_registro: grava o registro de perguntas e conta o limite.
-- atend_auth: cadastro de pessoas, login e eventos de segurança.
-- atend_relatorio: só LÊ o registro (painel e exportação).
-- atend_config: ligação com o WhatsApp (credencial cifrada), horário, prazo de guarda e regras.
-- atend_conversas: grava o que chega da Meta e mostra a lista ao dono.
-- atend_numeros: só LÊ datas e lados das mensagens, para responder ao Claude. Não vê contato.
do $$
declare
    nome text;
begin
    foreach nome in array array['atend_registro', 'atend_auth', 'atend_relatorio', 'atend_config',
                              'atend_conversas', 'atend_numeros'] loop
        if not exists (select 1 from pg_roles where rolname = nome) then
            execute format('create role %I login nosuperuser nocreatedb nocreaterole noinherit', nome);
        end if;
        execute format('alter role %I connection limit 20', nome);
        execute format('alter role %I set idle_in_transaction_session_timeout = %L', nome, '30s');
        execute format('alter role %I set statement_timeout = %L', nome, '10s');
    end loop;
end
$$;

alter role atend_relatorio set default_transaction_read_only = on;
alter role atend_relatorio set statement_timeout = '60s';
alter role atend_numeros set default_transaction_read_only = on;
alter role atend_numeros set statement_timeout = '15s';
