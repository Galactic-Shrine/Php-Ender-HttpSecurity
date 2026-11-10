<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Bridge\HttpSecurity;

use Closure;
use GalacticShrine\Ender\HttpFoundation\Request;
use GalacticShrine\Ender\HttpFoundation\Response;
use GalacticShrine\Ender\HttpKernel\MiddlewareInterface;
use GalacticShrine\Ender\HttpKernel\RequestHandlerInterface;
use GalacticShrine\Ender\Security\Authorization\AuthorizationChecker;
use GalacticShrine\Ender\Security\Principal;
use GalacticShrine\Translation\Contracts\TranslatableMessage;
use GalacticShrine\Translation\Contracts\TranslatorInterface;

/** Resolve a permission from a trusted server-side route policy, not a client header. */
final readonly class AuthorizationMiddleware implements MiddlewareInterface
{
    /** @param Closure(Request):?string $PermissionResolver */
    public function __construct(
        private AuthorizationChecker $Checker,
        private Closure $PermissionResolver,
        private ?TranslatorInterface $Translator = null,
        private string $Locale = 'en',
    ) {}

    public function Process(Request $Request, RequestHandlerInterface $Handler): Response
    {
        $Permission = ($this->PermissionResolver)($Request);
        if ($Permission === null) { return $Handler->Handle($Request); }
        $Principal = $Request->Attribute(Principal::class);
        if (!$Principal instanceof Principal) {
            return $this->Denied(401, 'ender.security.unauthorized', 'Authentication required.');
        }
        if (!$this->Checker->IsGranted($Principal, $Permission)) {
            return $this->Denied(403, 'ender.security.access_denied', 'Access denied.');
        }
        return $Handler->Handle($Request);
    }

    private function Denied(int $Status, string $Key, string $Fallback): Response
    {
        return new Response((new TranslatableMessage($Key, [], $Fallback, 'security'))
            ->Render($this->Translator, $this->Locale), $Status,
            ['content-type' => 'text/plain; charset=UTF-8', 'cache-control' => 'no-store']);
    }
}
