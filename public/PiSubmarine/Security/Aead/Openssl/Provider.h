#pragma once

#include "PiSubmarine/Security/Aead/Api/IProvider.h"

namespace PiSubmarine::Security::Aead::Openssl
{
    class Provider final : public Api::IProvider
    {
    public:
        [[nodiscard]] Error::Api::Result<Api::Ciphertext> Seal(
            const Api::Key& key,
            const ::PiSubmarine::Security::Nonce::Api::Nonce& nonce,
            const Api::Plaintext& plaintext,
            const Api::AssociatedData& associatedData) const override;

        [[nodiscard]] Error::Api::Result<Api::Plaintext> Open(
            const Api::Key& key,
            const ::PiSubmarine::Security::Nonce::Api::Nonce& nonce,
            const Api::Ciphertext& ciphertext,
            const Api::AssociatedData& associatedData) const override;
    };
}
