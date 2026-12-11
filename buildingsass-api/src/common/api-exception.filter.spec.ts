import { ArgumentsHost, BadRequestException, UnauthorizedException } from '@nestjs/common';
import { ApiExceptionFilter } from './api-exception.filter';

// Runs the filter against a fake response and returns what it sent.
function run(exception: unknown) {
  const json = jest.fn();
  const status = jest.fn().mockReturnValue({ json });
  const host = {
    switchToHttp: () => ({ getResponse: () => ({ status }) }),
  } as unknown as ArgumentsHost;

  new ApiExceptionFilter().catch(exception, host);
  return { status, json };
}

describe('ApiExceptionFilter', () => {
  it('answers HTTP 200 with the failure in the body for a client error', () => {
    const { status, json } = run(new BadRequestException('email is not valid'));

    expect(status).toHaveBeenCalledWith(200);
    expect(json).toHaveBeenCalledWith({ success: false, message: 'email is not valid', data: null });
  });

  it('uses the default message for an unauthorized error, still with HTTP 200', () => {
    const { status, json } = run(new UnauthorizedException());

    expect(status).toHaveBeenCalledWith(200);
    expect(json).toHaveBeenCalledWith({ success: false, message: 'Unauthorized', data: null });
  });

  it('hides the details of an unexpected error', () => {
    const { status, json } = run(new Error('database password is wrong'));

    expect(status).toHaveBeenCalledWith(200);
    expect(json).toHaveBeenCalledWith({ success: false, message: 'Something went wrong', data: null });
  });
});
