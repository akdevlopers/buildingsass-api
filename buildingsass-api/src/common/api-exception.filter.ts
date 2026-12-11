import { ArgumentsHost, Catch, ExceptionFilter, HttpException, HttpStatus, Logger } from '@nestjs/common';
import type { Response } from 'express';

// Every error becomes HTTP 200 with { success: false, message, data: null }, matching the success format.
// Unexpected errors are logged in full but return a generic message, so internals never leak.
@Catch()
export class ApiExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger('Exceptions');

  catch(exception: unknown, host: ArgumentsHost): void {
    const response = host.switchToHttp().getResponse<Response>();

    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      response.status(HttpStatus.OK).json({
        success: false,
        message: status >= 500 ? 'Something went wrong' : messageOf(exception),
        data: null,
      });
      return;
    }

    this.logger.error('Unhandled exception', exception instanceof Error ? exception.stack : String(exception));
    response.status(HttpStatus.OK).json({
      success: false,
      message: 'Something went wrong',
      data: null,
    });
  }
}

function messageOf(exception: HttpException): string {
  const body = exception.getResponse();
  if (typeof body === 'string') return body;

  const message = (body as { message?: string | string[] }).message;
  if (Array.isArray(message)) return message.join(', ');
  return message ?? exception.message;
}
