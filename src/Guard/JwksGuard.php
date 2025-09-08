<?php

declare(strict_types=1);

namespace HyperfJwksAuth\Guard;

use BadMethodCallException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Hyperf\HttpServer\Contract\RequestInterface;
use Hyperf\Stringable\Str;
use HyperfExtension\Auth\Contracts\AuthenticatableInterface;
use HyperfExtension\Auth\Contracts\GuardInterface;
use HyperfExtension\Auth\Contracts\UserProviderInterface;
use HyperfExtension\Auth\GuardHelpers;
use RuntimeException;

/**
 * @author  Aldi Arief <aldiarief598@gmail.com>
 */
class JwksGuard implements GuardInterface
{
    use GuardHelpers;

    public function __construct(
        UserProviderInterface      $provider,
        protected RequestInterface $request,
        protected array            $options = [],
    )
    {
        $this->provider = $provider;
    }

    public function user(): ?AuthenticatableInterface
    {
        $jwks = $this->jwks();
        $jwt = $this->bearerToken($this->request);

        if (empty($jwt)) {
            return null;
        }

        $decoded = JWT::decode($jwt, JWK::parseKeySet($jwks));

        return $this->provider->retrieveById($decoded->sub);
    }

    public function validate(array $credentials = []): bool
    {
        throw new BadMethodCallException();
    }

    protected function jwks(): array
    {
        if (empty($this->options['jwks'] ?? null)) {
            throw new RuntimeException('JWKS option is required.');
        }

        $jwksRaw = base64_decode($this->options['jwks']);

        return json_decode($jwksRaw, true);
    }

    protected function bearerToken(RequestInterface $request): ?string
    {
        $header = $request->getHeaderLine('Authorization');
        if (Str::startsWith($header, 'Bearer ')) {
            return Str::substr($header, 7);
        }

        return null;
    }
}