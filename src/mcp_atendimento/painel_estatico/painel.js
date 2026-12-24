(function () {
  "use strict";

  var raiz = document.getElementById("painel");
  if (!raiz || !window.fetch) {
    return;
  }
  var INTERVALO = 5000;
  var MAX_FALHAS = 3;
  var endereco = raiz.getAttribute("data-endereco");
  var assinatura = raiz.getAttribute("data-apps") || "";
  var falhas = 0;
  var temporizador = null;
  var ocupado = false;

  var cartaoEstado = document.getElementById("estado");
  var tituloEstado = document.getElementById("estado-titulo");
  var detalheEstado = document.getElementById("estado-detalhe");
  var corpo = document.getElementById("consultas-corpo");
  var status = document.getElementById("status-vivo");
  var botao = document.getElementById("atualizar");

  function texto(elemento, valor) {
    if (elemento) {
      elemento.textContent = valor;
    }
  }

  function mostrarStatus(mensagem, problema) {
    if (!status) {
      return;
    }
    status.textContent = mensagem;
    status.className = problema ? "status-vivo problema" : "status-vivo";
  }

  function celula(rotulo, classe) {
    var td = document.createElement("td");
    td.setAttribute("data-rotulo", rotulo);
    if (classe) {
      td.className = classe;
    }
    return td;
  }

  function linhaDaConsulta(item) {
    var tr = document.createElement("tr");
    var hora = celula("Hora");
    hora.textContent = item.hora;
    var pessoa = celula("Pessoa");
    pessoa.textContent = item.pessoa;
    var area = celula("Área");
    area.textContent = item.area;
    var linhas = celula("Linhas", "num");
    linhas.textContent = item.linhas;
    var tempo = celula("Tempo", "num");
    tempo.textContent = item.tempo;
    var resultado = celula("Resultado");
    var caixa = document.createElement("div");
    var etiqueta = document.createElement("span");
    etiqueta.className = "etiqueta etiqueta-" + item.situacao;
    etiqueta.textContent = item.rotulo;
    caixa.appendChild(etiqueta);
    if (item.cache) {
      var cache = document.createElement("span");
      cache.className = "cache";
      cache.textContent = " (do cache)";
      caixa.appendChild(cache);
    }
    if (item.motivo) {
      var motivo = document.createElement("span");
      motivo.className = "motivo";
      motivo.textContent = item.motivo;
      caixa.appendChild(motivo);
    }
    resultado.appendChild(caixa);
    [hora, pessoa, area, linhas, tempo, resultado].forEach(function (td) {
      tr.appendChild(td);
    });
    return tr;
  }

  function aplicar(dados) {
    if (dados.apps !== assinatura) {
      window.location.reload();
      return;
    }
    if (cartaoEstado) {
      cartaoEstado.className = "cartao estado estado-" + dados.estado.codigo;
    }
    texto(tituloEstado, dados.estado.titulo);
    texto(detalheEstado, dados.estado.detalhe);
    Object.keys(dados.numeros).forEach(function (nome) {
      texto(document.getElementById("numero-" + nome), dados.numeros[nome]);
    });
    if (corpo) {
      var novo = document.createDocumentFragment();
      dados.consultas.forEach(function (item) {
        novo.appendChild(linhaDaConsulta(item));
      });
      corpo.replaceChildren(novo);
    }
    var vazio = document.getElementById("sem-consultas");
    if (vazio) {
      vazio.hidden = dados.consultas.length > 0;
    }
  }

  function atualizar() {
    if (ocupado) {
      return Promise.resolve();
    }
    ocupado = true;
    return fetch(endereco, {
      credentials: "same-origin",
      cache: "no-store",
      headers: { Accept: "application/json" }
    })
      .then(function (resposta) {
        if (resposta.status === 401 || resposta.status === 403) {
          throw new Error("sessao");
        }
        if (!resposta.ok) {
          throw new Error("http");
        }
        return resposta.json();
      })
      .then(function (dados) {
        falhas = 0;
        aplicar(dados);
        mostrarStatus("Ao vivo. Atualizado às " + dados.atualizado + ".", false);
      })
      .catch(function (erro) {
        falhas += 1;
        if (erro && erro.message === "sessao") {
          mostrarStatus("Sua sessão acabou. Entre de novo para continuar.", true);
          parar();
          return;
        }
        mostrarStatus("Não consegui atualizar sozinho. Use o botão Atualizar.", true);
        if (falhas >= MAX_FALHAS) {
          parar();
        }
      })
      .then(function () {
        ocupado = false;
      });
  }

  function parar() {
    if (temporizador !== null) {
      window.clearInterval(temporizador);
      temporizador = null;
    }
  }

  function iniciar() {
    parar();
    temporizador = window.setInterval(atualizar, INTERVALO);
  }

  document.addEventListener("visibilitychange", function () {
    if (document.hidden) {
      parar();
    } else {
      falhas = 0;
      atualizar();
      iniciar();
    }
  });

  if (botao) {
    botao.addEventListener("click", function (evento) {
      evento.preventDefault();
      falhas = 0;
      mostrarStatus("Atualizando…", false);
      atualizar().then(function () {
        if (temporizador === null && !document.hidden && falhas === 0) {
          iniciar();
        }
        if (falhas > 0) {
          window.location.reload();
        }
      });
    });
  }

  if (!document.hidden) {
    iniciar();
  }
  mostrarStatus("Ao vivo: atualiza sozinho a cada 5 segundos.", false);
})();
