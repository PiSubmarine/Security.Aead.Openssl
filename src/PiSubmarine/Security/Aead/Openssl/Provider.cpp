#include "PiSubmarine/Security/Aead/Openssl/Provider.h"

#include <array>
#include <cstddef>
#include <memory>

#include <openssl/evp.h>

#include "PiSubmarine/Error/Api/MakeError.h"
#include "PiSubmarine/Security/Aead/Api/ErrorCode.h"

namespace PiSubmarine::Security::Aead::Openssl
{
    namespace
    {
        constexpr std::size_t KeySize = 32;
        constexpr std::size_t NonceSize = 12;
        constexpr std::size_t TagSize = 16;

        struct EvpCipherContextDeleter
        {
            void operator()(EVP_CIPHER_CTX* context) const noexcept
            {
                EVP_CIPHER_CTX_free(context);
            }
        };

        using EvpCipherContext = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherContextDeleter>;

        [[nodiscard]] Error::Api::Error MakeContractError(const Api::ErrorCode code)
        {
            return Error::Api::MakeError(Error::Api::ErrorCondition::ContractError, make_error_code(code));
        }

        [[nodiscard]] Error::Api::Error MakeDeviceError(const Api::ErrorCode code)
        {
            return Error::Api::MakeError(Error::Api::ErrorCondition::DeviceError, make_error_code(code));
        }

        [[nodiscard]] Error::Api::Result<EvpCipherContext> CreateCipherContext()
        {
            EvpCipherContext context(EVP_CIPHER_CTX_new());
            if (!context)
            {
                return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
            }

            return context;
        }
    }

    Error::Api::Result<Api::Ciphertext> Provider::Seal(
        const Api::Key& key,
        const ::PiSubmarine::Security::Nonce::Api::Nonce& nonce,
        const Api::Plaintext& plaintext,
        const Api::AssociatedData& associatedData) const
    {
        if (key.Value.size() != KeySize)
        {
            return std::unexpected(MakeContractError(Api::ErrorCode::InvalidKey));
        }

        if (nonce.Value.size() != NonceSize)
        {
            return std::unexpected(MakeContractError(Api::ErrorCode::InvalidNonce));
        }

        auto contextResult = CreateCipherContext();
        if (!contextResult.has_value())
        {
            return std::unexpected(contextResult.error());
        }

        auto& context = *contextResult;
        if (EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.Value.size()), nullptr) != 1 ||
            EVP_EncryptInit_ex(
                context.get(),
                nullptr,
                nullptr,
                reinterpret_cast<const unsigned char*>(key.Value.data()),
                reinterpret_cast<const unsigned char*>(nonce.Value.data())) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        int outputLength = 0;
        if (!associatedData.Value.empty() &&
            EVP_EncryptUpdate(
                context.get(),
                nullptr,
                &outputLength,
                reinterpret_cast<const unsigned char*>(associatedData.Value.data()),
                static_cast<int>(associatedData.Value.size())) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        Api::Ciphertext ciphertext;
        ciphertext.Value.resize(plaintext.Value.size() + TagSize);

        int ciphertextLength = 0;
        if (!plaintext.Value.empty() &&
            EVP_EncryptUpdate(
                context.get(),
                reinterpret_cast<unsigned char*>(ciphertext.Value.data()),
                &ciphertextLength,
                reinterpret_cast<const unsigned char*>(plaintext.Value.data()),
                static_cast<int>(plaintext.Value.size())) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        int finalLength = 0;
        if (EVP_EncryptFinal_ex(
                context.get(),
                reinterpret_cast<unsigned char*>(ciphertext.Value.data()) + ciphertextLength,
                &finalLength) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        std::array<unsigned char, TagSize> tag{};
        if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG, TagSize, tag.data()) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        ciphertext.Value.resize(static_cast<std::size_t>(ciphertextLength + finalLength + TagSize));
        for (std::size_t index = 0; index < TagSize; ++index)
        {
            ciphertext.Value[static_cast<std::size_t>(ciphertextLength + finalLength) + index] =
                static_cast<std::byte>(tag[index]);
        }

        return ciphertext;
    }

    Error::Api::Result<Api::Plaintext> Provider::Open(
        const Api::Key& key,
        const ::PiSubmarine::Security::Nonce::Api::Nonce& nonce,
        const Api::Ciphertext& ciphertext,
        const Api::AssociatedData& associatedData) const
    {
        if (key.Value.size() != KeySize)
        {
            return std::unexpected(MakeContractError(Api::ErrorCode::InvalidKey));
        }

        if (nonce.Value.size() != NonceSize)
        {
            return std::unexpected(MakeContractError(Api::ErrorCode::InvalidNonce));
        }

        if (ciphertext.Value.size() < TagSize)
        {
            return std::unexpected(MakeContractError(Api::ErrorCode::InvalidCiphertext));
        }

        auto contextResult = CreateCipherContext();
        if (!contextResult.has_value())
        {
            return std::unexpected(contextResult.error());
        }

        auto& context = *contextResult;
        if (EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.Value.size()), nullptr) != 1 ||
            EVP_DecryptInit_ex(
                context.get(),
                nullptr,
                nullptr,
                reinterpret_cast<const unsigned char*>(key.Value.data()),
                reinterpret_cast<const unsigned char*>(nonce.Value.data())) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        int outputLength = 0;
        if (!associatedData.Value.empty() &&
            EVP_DecryptUpdate(
                context.get(),
                nullptr,
                &outputLength,
                reinterpret_cast<const unsigned char*>(associatedData.Value.data()),
                static_cast<int>(associatedData.Value.size())) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        const auto payloadSize = ciphertext.Value.size() - TagSize;
        Api::Plaintext plaintext;
        plaintext.Value.resize(payloadSize);

        int plaintextLength = 0;
        if (payloadSize > 0 &&
            EVP_DecryptUpdate(
                context.get(),
                reinterpret_cast<unsigned char*>(plaintext.Value.data()),
                &plaintextLength,
                reinterpret_cast<const unsigned char*>(ciphertext.Value.data()),
                static_cast<int>(payloadSize)) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        std::array<unsigned char, TagSize> tag{};
        for (std::size_t index = 0; index < TagSize; ++index)
        {
            tag[index] = static_cast<unsigned char>(ciphertext.Value[payloadSize + index]);
        }

        if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG, TagSize, tag.data()) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::EncryptionFailed));
        }

        int finalLength = 0;
        if (EVP_DecryptFinal_ex(
                context.get(),
                reinterpret_cast<unsigned char*>(plaintext.Value.data()) + plaintextLength,
                &finalLength) != 1)
        {
            return std::unexpected(MakeDeviceError(Api::ErrorCode::AuthenticationFailed));
        }

        plaintext.Value.resize(static_cast<std::size_t>(plaintextLength + finalLength));
        return plaintext;
    }
}
