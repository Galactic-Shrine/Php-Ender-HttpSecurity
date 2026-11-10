<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Bridge\HttpSecurity;

use Closure;
use GalacticShrine\Ender\Csrf\CsrfTokenManager;
use GalacticShrine\Ender\HttpFoundation\Request;
use GalacticShrine\Ender\HttpFoundation\Response;
use GalacticShrine\Ender\HttpKernel\MiddlewareInterface;
use GalacticShrine\Ender\HttpKernel\RequestHandlerInterface;
use GalacticShrine\Ender\Session\Session;
use GalacticShrine\Translation\Contracts\TranslatableMessage;
use GalacticShrine\Translation\Contracts\TranslatorInterface;

/** Apply only to cookie-authenticated browser routes, not stateless Bearer APIs. */
final readonly class CsrfMiddleware implements MiddlewareInterface
{
    /** @param ?Closure(Request):string $PurposeResolver */
    public function __construct(
        private CsrfTokenManager $Tokens,
        private ?Closure $PurposeResolver = null,
        private ?TranslatorInterface $Translator = null,
        private string $Locale = 'en',
    ) {}

    public function Process(Request $Request, RequestHandlerInterface $Handler): Response
    {
        if (in_array(strtoupper($Request->Method), ['GET', 'HEAD', 'OPTIONS', 'TRACE'], true)) {
            return $Handler->Handle($Request);
        }
        $Session = $Request->Attribute(Session::class);
        $Token = $Request->Header('x-csrf-token') ?? $Request->FormParameter('_csrf_token');
        $Purpose = $this->PurposeResolver === null
            ? strtoupper($Request->Method) . ':' . $Request->Path
            : ($this->PurposeResolver)($Request);
        if (!$Session instanceof Session || !is_string($Token) || !$this->Tokens->Consume($Session, $Purpose, $Token)) {
            $Message = (new TranslatableMessage('ender.security.csrf_invalid', [], 'Invalid CSRF token.', 'security'))
                ->Render($this->Translator, $this->Locale);
            return new Response($Message, 403, [
                'content-type' => 'text/plain; charset=UTF-8', 'cache-control' => 'no-store',
            ]);
        }
        return $Handler->Handle($Request);
    }
}
