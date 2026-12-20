// Preserve links to symbols on the original single-page API reference.
const referenceSections = {
  "client-and-response": "client/",
  callbacks: "streaming/",
  url: "utilities/",
  "status-phrases": "utilities/",
  errors: "exceptions/",
};

const referenceSymbols = {
  Client: "client/",
  Response: "response/",
  StreamCallback: "streaming/",
  ProgressCallback: "streaming/",
  CurlURL: "utilities/",
  HTTPStatus: "utilities/",
  exceptions: "exceptions/",
};

function followReferenceLink() {
  if (!window.location.pathname.endsWith("/reference/")) {
    return;
  }

  const fragment = window.location.hash.slice(1);
  const symbol = /^redc\.([a-zA-Z]+)(?:[.-]|$)/.exec(fragment);

  if (symbol && Object.hasOwn(referenceSymbols, symbol[1])) {
    window.location.replace(referenceSymbols[symbol[1]] + window.location.hash);
  } else if (Object.hasOwn(referenceSections, fragment)) {
    window.location.replace(referenceSections[fragment]);
  }
}

document$.subscribe(followReferenceLink);
window.addEventListener("hashchange", followReferenceLink);
