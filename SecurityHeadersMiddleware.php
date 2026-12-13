<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Bridge\HttpSecurity;

use GalacticShrine\Translation\Contracts\ExceptionMessages;
use GalacticShrine\Ender\HttpFoundation\Request;
use GalacticShrine\Ender\HttpFoundation\Response;
use GalacticShrine\Ender\HttpKernel\MiddlewareInterface;
use GalacticShrine\Ender\HttpKernel\RequestHandlerInterface;

/** App-configured baseline headers; HSTS/CSP must be enabled deliberately for each deployment. */
final readonly class SecurityHeadersMiddleware implements MiddlewareInterface
{
    public function __construct(
        private ?string $ContentSecurityPolicy = null,
        private bool $EnableHsts = false,
        private int $HstsMaxAge = 31536000,
    ) {
        if ($HstsMaxAge < 0) {
            throw ExceptionMessages::Attach(
                new \InvalidArgumentException('Invalid HSTS max age.'),
                'ender.http.security_policy_invalid',
            );
        }
    }

    public function Process(Request $Request, RequestHandlerInterface $Handler): Response
    {
        return $this->Apply($Handler->Handle($Request));
    }

    /** Can also be used by SecurityHeadersListener for kernel-generated error pages. */
    public function Apply(Response $Response): Response
    {
        if ($Response->Header('x-content-type-options') === null) {
            $Response = $Response->WithHeader('x-content-type-options', 'nosniff');
        }
        if ($Response->Header('referrer-policy') === null) {
            $Response = $Response->WithHeader('referrer-policy', 'no-referrer');
        }
        if ($Response->Header('x-frame-options') === null) {
            $Response = $Response->WithHeader('x-frame-options', 'DENY');
        }
        if ($this->ContentSecurityPolicy !== null && $Response->Header('content-security-policy') === null) {
            $Response = $Response->WithHeader('content-security-policy', $this->ContentSecurityPolicy);
        }
        if ($this->EnableHsts && $Response->Header('strict-transport-security') === null) {
            $Response = $Response->WithHeader('strict-transport-security', 'max-age=' . $this->HstsMaxAge);
        }
        return $Response;
    }
}
