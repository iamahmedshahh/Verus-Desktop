import {IdentityUpdateRequestDetails} from 'verus-typescript-primitives';

import {encryptCredentialsInContentMultiMap} from '../../../utils/credentials/encryptCredentials';
import {ZGetEncryptionAddressArgs, ZGetEncryptionAddressResult} from '../../zgetencryptionaddress';

// identityUpdatePolicy.js uses module.exports, so it can only be required.
// eslint-disable-next-line @typescript-eslint/no-require-imports
const {assertSingleSignatureIdentity} = require('../../identityUpdatePolicy');

// eslint-disable-next-line @typescript-eslint/no-explicit-any
module.exports = (api: any) => {
  api.native.verusid.identity.execute_identity_update_request = async (
    coin: string,
    detail: IdentityUpdateRequestDetails
  ) => {
    // Replace any values that need to be encrypted before updating the identity.
    if (!detail.identity) {
      throw new Error('IdentityUpdateRequest does not contain an identity.');
    }

    // Find the identity by its address like Verus Mobile, since a sub-ID can have the same name
    // as another identity. Generic requests only run on VRSC or VRSCTEST.
    const address = detail.getIdentityAddress(coin === 'VRSCTEST');

    // Change the identity name in the detail to include `@` at the end so that it is valid
    // for the updateidentity daemon call.
    detail.identity.name = detail.identity.name + '@';
    const identity = await api.native.get_identity(coin, address);

    if (!identity) {
      throw new Error(`No identity found for ${address}.`);
    }

    // Same rule as update_id: Desktop only changes single-signature identities.
    assertSingleSignatureIdentity(identity.identity);

    const zaddress = identity.identity.privateaddress;

    if (!zaddress) {
      throw new Error(`No z-address found for identity ${address}.`);
    }

    const args: ZGetEncryptionAddressArgs = {
      address: zaddress,
      fromid: address,
      toid: address,
    };

    // Generate the viewing key and encryption address to encrypt the credentials.
    const encryptionAddressInfo: ZGetEncryptionAddressResult =
      await api.native.z_get_encryption_address(coin, args);

    const contentmultimap = detail.identity.contentMultiMap;

    if (contentmultimap) {
      await encryptCredentialsInContentMultiMap(
        api,
        coin,
        address,
        contentmultimap,
        encryptionAddressInfo.ivk,
        encryptionAddressInfo.address
      );
    }

    const jsonidentity = detail.toCLIJson();
    const changedFields = Object.fromEntries(
      Object.entries(jsonidentity).filter(([, value]) => value !== undefined)
    );
    assertSingleSignatureIdentity({...identity.identity, ...changedFields});

    const txid = await api.native.update_identity(coin, jsonidentity);

    return {txid: txid};
  };

  api.setPost(
    '/native/verusid/identity/execute_identity_update_request',
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    async (req: any, res: any) => {
      const {chainTicker, detailJSON} = req.body;
      let pendingDetail = null;

      try {
        // The consent window may only update an identity its focused request asks for, once.
        pendingDetail = api.loginConsentUi.beginCallerDetail(req, 'identity-update', detailJSON);
        const detail = IdentityUpdateRequestDetails.fromJson(detailJSON);
        const result = await api.native.verusid.identity.execute_identity_update_request(
          chainTicker,
          detail
        );

        pendingDetail?.consume();
        res.send(
          JSON.stringify({
            msg: 'success',
            result,
          })
        );
      } catch (e) {
        pendingDetail?.release();
        const message = e instanceof Error ? e.message : String(e);
        res.send(
          JSON.stringify({
            msg: 'error',
            result: message,
          })
        );
      }
    }
  );

  return api;
};
