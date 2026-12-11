const assert = require("assert");
const { describe, it } = require("node:test");
const { DataDescriptor } = require("verus-typescript-primitives");

const CHAIN = "VRSCTEST";
const IDENTITY = "i5f5njYtso65186mo5WHMkRme9YG6hrZE2";
const REPLY_ADDRESS =
  "zs1anxaua04mnl7dz2mjpflhw0mt73uxy9rjac53lgduk02kh3lnf0hxufk9d76j5uep5j55f5h5rk";
const ROUTE = "/native/verusid/generic/encrypt_generic_response_details";

const ENCRYPTED_DESCRIPTOR = new DataDescriptor({
  flags: DataDescriptor.FLAG_ENCRYPTED_DATA,
  objectdata: Buffer.alloc(48, 3),
  epk: Buffer.alloc(32, 9),
}).toJson();

// A Desktop API with signdata answered by signdataResult.
const createApi = (signdataResult) => {
  const calls = [];
  const posts = new Map();
  const api = {
    native: {
      verusid: { generic: {} },
      async sign_data(coin, params, options) {
        calls.push({ coin, params, options });
        return signdataResult;
      },
    },
    setPost(url, handler, forceEncryption) {
      posts.set(url, { handler, forceEncryption });
    },
  };
  require("../routes/api/native/verusid/generic/encryptGenericResponseDetails").default(api);
  return { api, calls, posts };
};

const encrypt = (api, detailsHex) =>
  api.native.verusid.generic.encrypt_generic_response_details(
    CHAIN,
    detailsHex,
    IDENTITY,
    REPLY_ADDRESS
  );

describe("generic response encryption", function () {
  it("asks the daemon to encrypt the details to the request address", async function () {
    const { api, calls } = createApi({
      mmrdescriptor_encrypted: { datadescriptors: [ENCRYPTED_DESCRIPTOR] },
    });

    assert.deepStrictEqual(await encrypt(api, "abcd"), ENCRYPTED_DESCRIPTOR);
    assert.deepStrictEqual(calls, [
      {
        coin: CHAIN,
        params: { address: IDENTITY, messagehex: "abcd", encrypttoaddress: REPLY_ADDRESS },
        // The details are the plain answer, so the daemon call stays out of the logs.
        options: { redactLogs: true },
      },
    ]);
  });

  it("refuses details that are not hex", async function () {
    const { api, calls } = createApi({});

    for (const detailsHex of ["", "abc", "zz", 7]) {
      await assert.rejects(encrypt(api, detailsHex), /must be a hex string/);
    }
    assert.strictEqual(calls.length, 0);
  });

  it("refuses a descriptor the daemon did not encrypt", async function () {
    const plain = new DataDescriptor({ objectdata: Buffer.from("plain") }).toJson();
    const { api } = createApi({ mmrdescriptor_encrypted: { datadescriptors: [plain] } });

    await assert.rejects(encrypt(api, "abcd"), /did not encrypt/);
  });

  it("refuses a descriptor that carries a key to open it", async function () {
    for (const key of ["ivk", "ssk"]) {
      const withKey = new DataDescriptor({
        flags: DataDescriptor.FLAG_ENCRYPTED_DATA,
        objectdata: Buffer.alloc(48, 3),
        epk: Buffer.alloc(32, 9),
        [key]: Buffer.alloc(32, 5),
      }).toJson();
      const { api } = createApi({ mmrdescriptor_encrypted: { datadescriptors: [withKey] } });

      await assert.rejects(encrypt(api, "abcd"), /decryption key/);
    }
  });

  it("refuses an answer without an encrypted descriptor", async function () {
    const { api } = createApi({ signature: "AQ==" });

    await assert.rejects(encrypt(api, "abcd"), /No encrypted data descriptor/);
  });

  it("only takes the details over the encrypted API channel", function () {
    const { posts } = createApi({});

    assert.strictEqual(posts.get(ROUTE).forceEncryption, true);
  });

  it("answers the consent window with the encrypted descriptor or the error", async function () {
    const { posts } = createApi({
      mmrdescriptor_encrypted: { datadescriptors: [ENCRYPTED_DESCRIPTOR] },
    });
    const send = async (body) => {
      let sent;
      await posts.get(ROUTE).handler({ body }, { send(value) { sent = JSON.parse(value); } });
      return sent;
    };
    const body = { chainTicker: CHAIN, identity: IDENTITY, zaddress: REPLY_ADDRESS };

    assert.deepStrictEqual(await send({ ...body, detailsHex: "abcd" }), {
      msg: "success",
      result: ENCRYPTED_DESCRIPTOR,
    });
    assert.deepStrictEqual(await send({ ...body, detailsHex: "nothex" }), {
      msg: "error",
      result: "The response details must be a hex string.",
    });
  });
});
